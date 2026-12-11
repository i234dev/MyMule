# Revisión de seguridad independiente de la fase 2

Commit revisado: `d3d887d` de la rama `ed3k` (código de la fase 2 en `649a98b`). Hicieron la
revisión dos revisores independientes, en paralelo y en solo lectura:
- **A:** `internal/obfs`, la anti-amplificación y los parches QUIC-002/004.
- **B:** `transport/budget.go`, la deduplicación y los parches QUIC-002/003.

**Veredicto: nada crítico ni grave.** Hay 4 problemas medios y varios leves que conviene
corregir antes de cerrar la fase 2.

Cómo corregirlos: cada arreglo lleva un test de regresión que falle antes y pase después; los
cambios en quic-go van en sus parches, nunca a mano en `gen/`; al final, `-check` dos veces,
`go vet`, todos los tests, el aislamiento y los tres workflows manuales en GitHub.

Los resultados posteriores constan en el [seguimiento de las correcciones](#seguimiento-de-las-correcciones).

## Demostraciones

Están en `ed3k/reviews/phase2/`, con extensión `.go.txt` para que no compilen dentro del
módulo:
- `obfs_token_demo_test.go.txt` (revisor A): `TestDemo…`
- `budget_demos_test.go.txt` (revisor B): `TestRev…`

Para ejecutarlas, cópialas como `*_test.go` en `ed3k/transport/` (o usa `go test -overlay`) y
lanza `go test ./transport/ -run 'TestDemo|TestRev' -v`. Bórralas después; no se integran tal
cual. Los arreglos deben convertir cada demostración en un test de regresión propio.

---

## Medios

### M-A1. Los tokens de validación de dirección solo atan la IP, y una conexión validada por token se salta el límite de 3×

- **Dónde:** `third_party/gen/quic/internal/handshake/token_generator.go:172`
  (`encodeRemoteAddr` guarda solo `udpAddr.IP`); `third_party/gen/quic/server.go:740,839`
  (`configureDatagramWriter(config, clientAddrVerified)`); `internal/obfs/socket.go:302` (las
  escrituras validadas nunca se cobran del crédito). El servidor emite NEW_TOKEN en cada
  handshake completo (`connection.go:1007`), válido 24 h y sin control de reutilización.
- **Ataque:** con un token de la IP X, el atacante envía Initials con origen X:puerto_víctima.
  El servidor considera validado un puerto que nunca demostró ser alcanzable y retransmite su
  vuelo hasta agotar el tiempo del handshake. Para conseguir un token de X basta compartir NAT
  o CGNAT con la víctima, haber tenido esa IP dinámica en las últimas 24 h, o repetir un token
  de Retry dentro de sus 10 s.
- **Demostración** (`TestDemo…`), con un token emitido a 127.0.0.1:p1 y presentado desde
  127.0.0.1:p2, que envía un solo vuelo y se calla:

  | Caso | Recibió | Envió | Ratio |
  |---|---|---|---|
  | Token de otro puerto | 1.370 B | 10.469 B | **7,64×** |
  | Sin token (control) | 1.281 B | 2.740 B | 2,14× |

- **Contexto:** RFC 9000 §8.1.3 tolera tokens atados solo a la IP y es el comportamiento de
  quic-go upstream, pero choca con la regla de bytes de cable del §4.4.
- **Arreglo, uno de estos:**
  - Incluir el puerto en la dirección codificada en el token.
  - Seguir cobrando el crédito de obfs a las conexiones validadas por token hasta que el
    handshake termine (pasar `validated=false` en `server.go:839` y apoyarse en
    `handleHandshakeComplete`).
  - Dejar de emitir NEW_TOKEN: el perfil cliente no tiene `TokenStore` y nunca los usa. Es la
    opción más sencilla.

### M-B1. Una dirección sin presupuesto puede crear baneos sin límite (agotamiento de memoria)

- **Dónde:** `transport/budget.go:162-173`. `charge` registra la fila del nodo y crea baneos
  antes de devolver BUSY por la fila del host, así que el límite de 30/min por dirección no
  frena la creación de baneos.
- **Ataque:** una sola IP completa handshakes con claves nuevas, 11 por clave. Cada clave deja
  una entrada de 24 h en `b.bans`; el único límite es el ritmo de handshakes del servidor
  (~8,6 M entradas al día a 1.100 handshakes/s). Además, `prune` (`budget.go:131-143`) recorre
  todo el mapa de baneos una vez por minuto, con el mutex que se toma en el handshake de cada
  conexión.
- **Demostración** `TestRevBanGrowthFromBusyHost`: con una IPv4 y 55.000 cobros salen
  `bans=5000`, aunque la fila del host estaba en BUSY desde el cobro 31.
- **Arreglo:**
  - Devolver BUSY por un host sin presupuesto (y no exento) antes de tocar la fila del nodo.
    Así quedan como máximo unos 3 baneos por minuto y dirección.
  - Poner además un tope a `len(bans)`.
  - Mantener la comprobación de baneo activo por delante, para que DENIED siga ganando.

### M-B2. Los handshakes rechazados rellenan la ventana del host, y con más de 30/min sostenidos no entra nadie

- **Dónde:** `budget.go:104-121`. Pasado el límite, `record` tira la marca más antigua y
  añade la del intento rechazado, así que la ventana siempre contiene los 30 intentos más
  recientes.
- **Ataque:** alguien que comparte CGNAT o /64 con otros nodos hace un handshake cada 2 s o
  menos y deja fuera a toda la dirección indefinidamente. Un grupo honesto detrás del mismo
  CGNAT que reintente a más de 30/min se bloquea a sí mismo igual.
- **Demostración** `TestRevHostStarvation`: 30 en t=0 y después 1/s durante 10 min; entra 0 de
  600.
- **Especificación:** el §4.6 dice "address admitted again as the minute moves on". No aclara
  si los rechazados cuentan; el comentario del código muestra que fue deliberado, pero el
  efecto es malo.
- **Arreglo:** no registrar las conexiones rechazadas en la fila del host (contar solo las
  admitidas), o llevar un contador aparte acotado.

### M-B3. Un nodo puede mantener muchas conexiones aceptadas que nunca se drenan

- **Dónde:** `budget.go:243-258` y `267-285`.
- **Cuándo pasa:** cuando tenemos una conexión saliente al nodo y nuestro node ID es el menor.
  Cada nueva conexión entrante de ese node ID se compara solo con `primary` (la nuestra), se
  declara perdedora de la marcación simultánea, se entrega a `Accept` y queda en drenaje.
  `drain` no tiene límite y sigue aceptando intercambios nuevos del otro nodo pasados los 5 s:
  un solo stream abierto la mantiene viva para siempre.
- **Demostración** `TestRevLosersAccumulate` (con la espera acortada a 300 ms): 8 conexiones
  extra del mismo node ID siguen abiertas a los 2 s, hay 9 enlaces vivos y un intercambio
  abierto mucho después todavía se atiende.
- **Límites que sí hay:** 10/min por nodo, 64 por host y 256 por sitio. Las direcciones
  privadas en una red con nombre no tienen límite de conexiones abiertas.
- Rompe "como máximo una conexión por nodo y familia" y "no abrir nada nuevo en la otra".
- **Arreglo:**
  - Rechazar con CLOSED una entrada nueva si ya hay otra perdedora en drenaje de ese nodo y
    familia.
  - Limitar el tiempo de drenaje (por ejemplo, 30 s después del asentamiento).
  - Rechazar o resetear los streams que se abran en una perdedora después de perder.

---

## Leves

| ID | Dónde | Problema | Arreglo |
|---|---|---|---|
| L-A1 | `internal/obfs/socket.go:127-129,166-186,302` | El crédito es por dirección y los flujos validados lo rellenan sin gastarlo, así que unos Initials falsificados hacia un nodo ya activo salen a ~3,5-3,7× en vez de 3× (estimado, sin demostrar). | Contar bytes de cable por conexión, o no dar crédito a datagramas que QUIC lleva a una conexión ya validada. |
| L-A2 | `socket.go:171-175` | Desalojar entradas de la tabla de crédito permite tumbar handshakes: con 65.536 orígenes falsos (el `obf_id` es público) se borra el crédito de los handshakes en curso y las respuestas se descartan. | Desalojar primero las caducadas o las de menos crédito, y no dejar que direcciones nunca respondidas desplacen a las que tienen un intento QUIC vivo. |
| L-A3 | `socket.go:134-153` | El demultiplexado no aplica la separación de roles del §4.5 (paso 1/paso 2 frente a perspectiva cliente o servidor). Sin consecuencia explotable encontrada, porque el AEAD de QUIC autentica. | Pasar a QUIC la dirección con la que se desenmascaró y descartar si no coincide la perspectiva. |
| L-A4 | `socket.go:331-332` y `303-313` | El contador de "2 intentos fragmentados" cuenta datagramas y no vuelos; el respaldo por presupuesto también gasta un intento y un `msg_id`. Está permitido (SHOULD), pero debilita el disfraz. | Contar por vuelo de cada tipo de paquete largo. |
| L-A5 | `socket.go:291,340-345,356` | Desbordamiento de MTU latente: se aceptan datagramas QUIC de hasta 1.219 B y un fragmento añade 15 B, lo que puede dar 1.233 B. Hoy es inalcanzable (QUIC máximo 1.200, sin PMTUD). | Limitar el tamaño de pieza, o no fragmentar por encima de 1.217 B. |
| L-B1 | `budget.go:243-258` | Un nodo de ID mayor que se reinicia queda rechazado mientras tenemos una saliente muerta hacia él: la sonda PING de reinicio solo se usa cuando las dos conexiones son entrantes. No puede reconectar hasta nuestro idle (30 s) y cada intento gasta su cupo de 10/min. | En el caso de direcciones mezcladas, si la vieja lleva establecida más que una ventana de carrera, aplicarle la sonda PING y preferir la nueva si está callada. |
| L-B2 | `budget.go:55,168` | Los baneos son en memoria (un reinicio los borra) y usan el reloj monotónico, que no avanza en suspensión. | Documentar; opcionalmente persistir. |
| L-B3 | `budget.go:76` | `WithZone("")` junta en un solo cubo todas las direcciones `fe80::` de todas las interfaces; la exención "peer en la red local" no está implementada (solo hay exención en redes con nombre). Es la opción conservadora. | Revisar cuando exista el descubrimiento LAN. |
| L-B4 | `budget.go:86,201,218,225` | Las negativas locales devuelven `*quic.ApplicationError{DENIED/CLOSED}` con `Remote=false`, que se confunde con un código de cierre del otro nodo. | Usar errores centinela propios. |
| L-B5 | `budget.go:256-257` | Si la conexión ganadora muere durante el asentamiento, la perdedora se cierra igual y los dos se quedan sin conexión. Se recupera sola, pero gasta cupo. | Que la perdedora siga a la ganadora. |
| L-B6 | `budget.go:88` | Una sola marcación por nodo y familia bloquea las direcciones en paralelo que permite el §8.3. Una dirección falsa de X bloquea las marcaciones a X hasta que vence el tiempo. | Permitir un handshake por dirección. |

---

## `Config.PlainQUICForInterop` (decisión: sacarlo de la API normal)

Hoy activarlo quita la capa obfs **y también el presupuesto de conexiones** (`t.budget` queda
nil). Un nodo de producción con esa opción hablaría QUIC plano, reconocible, sin límites del
§4.6 y sin contabilidad de amplificación del binding.

- **Riesgo:** un error de configuración, o que alguien la inyecte para degradar la conexión.
  Es un booleano exportado y silencioso, que hoy usa `interop/goside/cmd/ed3k-peer/peer.go:171,228`.
- **Arreglo:** que solo exista para las pruebas, con un build tag (por ejemplo
  `//go:build ed3k_interop`, que se active solo en el workflow de interoperabilidad) o con un
  constructor en un paquete `internal/` que solo importen el peer de interop y los tests. Si
  tiene que seguir exportado, que falle cerrado y avise en el log.

---

## Comprobado y correcto (resumen)

**Revisor A, obfs:**
- **Códec:** límites sin pánicos (13-1.578 B, cualquier `pad_len`), magic comprobado antes de
  reservar memoria, máscara DATA exacta (cabecera + relleno + 64), salt nuevo por datagrama y
  por fragmento con las 7 exclusiones, `net_id`, tipos frente a cabeceras, PROBE de 8 bytes y
  dir 0, total ≥ 2 e idx < total, y los vectores oficiales pasan.
- **Reensamblado:** con todos sus límites y una contabilidad consistente.
- **Bytes cobrados:** todas las escrituras no validadas se cobran a tamaño de cable (relleno,
  fragmentos, retransmisiones, Retry, negociación de versión, rechazos y sondas de camino).
- **PROBE y resets:** PROBE nunca se responde; no se emiten stateless resets.
- **Migración:** solo a caminos validados y sin cambio de familia.
- **Claves y concurrencia:** cada conexión escribe con su `(obf_id, dir)` aunque compartan
  dirección, y el orden de locks es consistente.

**Revisor B, presupuesto:**
- **Autenticación:** solo se cuenta tras un handshake autenticado (`OnIncomingHandshakeComplete`),
  y una dirección falsificada no llega al cobro.
- **Baneos:** se banea solo por node ID, nunca por dirección.
- **Garantías de la fase 1 intactas:** identidad solo tras CertificateVerify y Finished, y nodo
  equivocado rechazado antes de enviar nuestra clave.
- **Conexiones rechazadas:** se cierran con el código correcto y nunca llegan a `Accept`; sin
  fugas de huecos.
- **Agrupación de direcciones:** /32, /64, /24 y /48, con IPv4 mapeada en IPv6.
- **Exenciones:** iguales a las del §8.2(8) y solo en redes con nombre.
- **Aritmética:** de ventanas y baneos.
- **Locks:** sin bloqueos bajo el mutex.
- **Deduplicación:** simétrica.
- **Sonda de reinicio (QUIC-003):** solo cuentan paquetes autenticados, así que nadie fuera del
  camino puede mantener viva una conexión vieja.

## No verificado (para tenerlo en cuenta)

- Si un stream que la aplicación nunca acepta mantiene `HasOpenBidiStreams` en true para
  siempre.
- La pérdida del único datagrama CONNECTION_CLOSE de una conexión rechazada: QUIC-002 desactiva
  la caché de retransmisión de conexiones cerradas, así que un BUSY o DENIED perdido se vería
  como un timeout en el cliente.
- Host ALPN y reanudación no están implementados, así que esas filas del §4.6 no se probaron.
- `-race` no se ejecutó en la revisión, aunque sí en el CI de GitHub.

---

## Seguimiento de las correcciones

Los cambios de código están en `cc045ab` y `f5b5510` de la rama `ed3k`.
La revisión original queda como registro del estado en `d3d887d`.

| ID | Resolución |
|---|---|
| M-A1 | Los tokens de QUIC conservan su función en el handshake y el socket aplica su propio límite hasta que QUIC valida la ruta. El binding omite la emisión de NEW_TOKEN. |
| M-B1 | Un baneo activo conserva prioridad. Un host sin cupo recibe BUSY antes de cargar el contador del nodo. La tabla admite hasta 65.536 baneos activos. |
| M-B2 | La ventana del host guarda solamente admisiones. Un rechazo deja expirar las marcas anteriores. |
| M-B3 | Cada nodo y familia dispone de un solo hueco de drenaje. Tras el asentamiento se cierran las solicitudes de nuevos intercambios en ambos sentidos. Los intercambios en curso tienen 30 s adicionales para terminar. |
| L-A1 y L-A3 | QUIC recibe el rol del datagrama y su tamaño en el cable. La dirección del binding tiene que coincidir con la perspectiva QUIC. El tráfico dirigido a una ruta validada deja de sumar crédito para salidas pendientes de validación. |
| L-A2 | La tabla reclama primero entradas caducadas o de direcciones especulativas. Una dirección nueva no desplaza una entrada protegida que ha financiado una salida de conexión y sigue vigente. |
| L-A4 | Solo un datagrama fragmentado que empezó a salir consume un intento. El respaldo a un datagrama entero devuelve el ID. Se mantiene la granularidad conservadora por datagrama emitido, permitida por el SHOULD de §4.4. |
| L-A5 | Los datagramas próximos al máximo que podrían excederlo con la cabecera de fragmento salen enteros. |
| L-B1 | Una conexión entrante puede sustituir una saliente antigua si la sonda de la saliente no recibe tráfico autenticado. |
| L-B2 y L-B3 | La documentación recoge los baneos en memoria, el reloj del proceso y la agrupación de link-local sin zona hasta el descubrimiento LAN. |
| L-B4 | Las negativas locales de Dial usan errores centinela. Un cierre remoto conserva su código QUIC. |
| L-B5 | Si cae la ganadora durante el asentamiento, la perdedora recupera el papel principal y vuelve a admitir intercambios. |
| L-B6 | Los diales pendientes se distinguen por nodo y endpoint. Dos intentos hacia el mismo endpoint comparten un solo hueco. |
| QUIC plano | La API normal usa el binding y el presupuesto. El constructor de QUIC plano está disponible en builds con la etiqueta `ed3k_interop`. |

Pasaron `go vet` y `go test` del módulo, con 1.360 pruebas correctas de primer nivel
y seis omisiones, dos ejecuciones de `upstream-sync -check`, el aislamiento frente a
`master` y `origin/master` y las pruebas del peer con la etiqueta `ed3k_interop`.

Las pruebas del módulo raíz también pasaron. Se verificó la compilación cruzada
para Linux arm64, Darwin amd64, FreeBSD amd64 y arm64 y Windows arm64.
El fuzzing local del decodificador completó 1.044.068 ejecuciones en 30 s sin fallos.

La [interoperabilidad manual](https://github.com/i234dev/MyMule/actions/runs/48887816672)
conservó 13 casos con aserciones y dos de observación. Los dos artefactos contienen
únicamente informes, logs y registros de versiones de la compilación etiquetada.
La [vigilancia de dependencias](https://github.com/i234dev/MyMule/actions/runs/48887816902)
quedó sin avisos.

El [CI manual](https://github.com/i234dev/MyMule/actions/runs/48887816609) pasó en Linux, Windows y macOS.
Pasaron también el detector de carreras, el aislamiento, la generación reproducible y 15 objetivos de fuzzing de 30 s.
