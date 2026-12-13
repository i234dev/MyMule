# ed3k en MyMule · revisión privada

**Prohibido publicar binarios con ed3k hasta que el creador haya validado la implementación.**
El trabajo permanece en la rama `ed3k`. La revisión se hace sobre el código fuente.
Sin etiquetas, releases, imágenes de contenedor ni artefactos binarios descargables.
El módulo raíz sigue sin importar ed3k.

## Resultado del 13 de diciembre de 2026

Código revisado hasta `ecd1039`, sobre la base pública `561a98b`. Para la conversación y los criterios de aceptación, ver [Propuesta de prueba privada](PARA-EL-AUTOR.md). El objetivo inmediato es probar el perfil de cliente e índice privado con eMuleQt.

| Área | Cambios y evidencia |
| --- | --- |
| Índice | `kad.TestIndexRestart` verifica la caducidad original, el rechazo de alteraciones y la separación de redes. El índice guarda datos firmados con la identidad local cada minuto durante el mantenimiento y al cerrar. Un corte abrupto puede perder las escrituras posteriores al último guardado. |
| Búsqueda | `node.TestSearchSignedName` comprueba la publicación opcional del nombre, las firmas y los filtros de palabras. `review.TestPrivateReview` descarga desde un cliente nuevo después de reiniciar el índice. |
| Relés | `node.TestVerifiedRelayInSourceRecord` comprueba la reserva, su inclusión en el anuncio de fuente y la autenticación directa del destino tras Punch. El cliente intenta mantener hasta dos reservas por familia y actualiza sus anuncios al cambiar de relé. |
| Transferencias | `node.TestResumeWithSparseProofsOnly` combina dos fuentes sin árbol completo. `transfer.TestSparseShare` comprueba pruebas de subrangos y rechaza valores alterados. |
| Turnos y daños | `TestSlotSurvivesFileSwitch`, `TestSlotOfferContinuesAsFileStream` y `TestConnectedWaiterReceivesReleasedSlot` cubren el cambio de archivo, la oferta de plaza en un nuevo flujo de la misma sesión y las consultas de hashes en espera. `TestProofRequiredAndPersistentPenalties` y `TestReportRechecksOnlySentData` cubren la política de exclusión local y la comprobación de avisos. |
| Coexistencia | `TestDerivedHashVector`, `TestSharedSocketDispatch` y `TestCoexistenceRequiresAuthenticatedPeer` comprueban el vector oficial, el reparto de UDP y la decisión de preferir una sesión autenticada. Ninguna de estas funciones se activa en el ejecutable clásico. |

En Linux amd64 con Go 1.27.5 pasaron los 35 paquetes de ed3k con pruebas, tanto en Go puro como con el detector de carreras. En 15 segundos por objetivo, el fuzzer de datagramas ejecutó 409.555 casos y el de frames 144.255 sin fallos. Se verificaron los módulos, el análisis estático, el árbol generado, Protobuf, el aislamiento, el puente con la API real y las pruebas del módulo raíz (36 paquetes con pruebas). La consulta de dependencias fijadas con `upstream-watch` terminó sin avisos. Se comprobó la compilación cruzada en Windows amd64, macOS arm64, Linux arm64 y FreeBSD amd64. No se ejecutó el cliente en esos cuatro destinos.

En una prueba adicional con Chromium y procesos locales se publicó el nombre de un archivo aleatorio, se reinició el índice y se descargaron 5.000.000 de bytes desde la web, primero en IPv4 y después en IPv6. Los bytes coincidieron en ambos casos. El navegador accedió a la API por HTTP en IPv4 de loopback en ambas pruebas. Las familias IPv4 e IPv6 corresponden a los intercambios UDP de ed3k. La prueba automatizada equivalente verifica también la raíz y el alias eD2K.

## Qué se puede reproducir

La referencia de protocolo es el commit `6609a35e2637ce11ed8d4b198c8901e4479510a8`
de ed3k-spec. En este módulo, con la versión de Go de `go.mod`, se pueden
ejecutar las siguientes comprobaciones locales.

```sh
CGO_ENABLED=0 go vet -tags ed3k_review ./...
CGO_ENABLED=0 go test -count=1 -tags ed3k_review ./...
CGO_ENABLED=1 go test -race -count=1 -tags ed3k_review ./...
CGO_ENABLED=0 go test -count=1 -v -run '^TestPrivateReview$' ./review
go mod verify
go run ./tools/upstream-sync -check
sh scripts/check-hybrid.sh
sh scripts/check-isolation.sh origin/master
```

Solo el detector de carreras necesita compilador C. En este equipo se usó Zig como compilador C mediante el ajuste de `CC` y se añadió `-ldflags=-linkmode=external` al comando de carreras. La prueba híbrida crea
un espacio de trabajo temporal de Go para que el test pueda importar ambos
módulos. Inicia el gestor de descargas clásico con una parte eD2K verificada y
otra ausente. El nodo ed3k tiene el primer bloque dañado después de indexarlo.
El test exige recuperar los primeros bytes del servidor REST de MyMule y los
últimos del nodo ed3k. Compara los bytes completos, la raíz BLAKE3 y el alias eD2K.

| Prueba | Qué comprueba |
|---|---|
| `kad.TestMaintenance`, `TestOfflineVoidsFailures` | Renovación por distancia, reintentos y conservación de contactos durante una desconexión |
| `node.TestCacheIsNotRoutingAuthority`, `TestRejectUnsafeSeed` | Los contactos guardados requieren autenticación. Se rechazan cachés caducadas, de otra red y destinos locales en la descarga HTTPS |
| `nat.TestProbeEvidence` | Dos sitios independientes para declarar accesibilidad y dos fallos para retirarla |
| `node.TestSourceDiscoveryByIndex` | Anuncio, consulta y descarga entre tres nodos locales |
| `node.TestResumeMixedSources` | Dos fuentes parciales, bytes locales y datos de una fuente heredada, con corrupción deliberada |
| `transfer.TestConnectedWaiterReceivesReleasedSlot` | El siguiente cliente conectado recibe el turno al liberarse la plaza |
| `review.TestHybridAPI` | Autenticación, origen web, petición por rango y protección de archivos ya terminados |

## Resultados locales del 12 de diciembre de 2026

Código revisado hasta `c514f98`, incluidos `0e31e4c` y `0e24f56`. En Linux amd64
con Go 1.27.5 pasaron los 35 paquetes de ed3k con pruebas, tanto en Go puro
como con el detector de carreras. También pasaron los 36 paquetes con pruebas
del cliente clásico, el análisis estático del módulo ed3k, la verificación de
dependencias, el generador, el test híbrido y el control de aislamiento.

En dos ensayos privados se transfirieron 5.000.000 bytes aleatorios por ensayo.
El primero usó enlaces directos. El segundo añadió un índice en un tercer proceso
y el receptor solo recibió el enlace del archivo. En ambos se compararon los bytes
y el alias eD2K. Los tres procesos se ejecutaron en la misma máquina.
No se ejecutaron workflows remotos sobre estos commits.

## Uso privado del entorno de pruebas

`cmd/local-review` requiere la etiqueta de compilación `ed3k_review` y una red
con nombre. Solo escucha HTTP en 127.0.0.1. Lee un objeto JSON de la entrada
estándar. Usa un directorio privado distinto por proceso, fuera del repositorio.
La clave del nodo se guarda en `node.pem`. Las descargas quedan en `files/`.
La aplicación guarda el archivo con la raíz hexadecimal como nombre y conserva
los parciales para reanudarlos. No sobrescribe archivos terminados. Se requiere
un sistema de archivos que admita enlaces duros.

Ejemplo de una sesión local desde `ed3k/` en una terminal privada.

```sh
export ED3K_REVIEW_TOKEN="$(openssl rand -hex 32)"
printf '%s\n' "$ED3K_REVIEW_TOKEN"
LAB="$(mktemp -d)"
CGO_ENABLED=0 go run -tags ed3k_review ./cmd/local-review <<JSON
{
  "Directory": "$LAB",
  "Network": "prueba-local",
  "Bind": "127.0.0.1",
  "TCPPort": 4662,
  "KadPort": 4672,
  "WebPort": 14711,
  "MyMule": "127.0.0.1:4711",
  "MaxBytes": 1073741824,
  "Share": [],
  "PublishNames": false,
  "Indexes": [],
  "Sources": []
}
JSON
```

Conserva el directorio indicado por `$LAB` si necesitas reanudar. La clave de revisión solo se introduce en la página local. Para usar datos
ya descargados por MyMule se necesita además la variable `MYMULE_API_KEY`
con la clave de su API local, distinta de la anterior, un enlace con alias
eD2K y activar el modo híbrido. No se envían claves a los peers. La clave
de la API solo se usa con una dirección de loopback y sin redirecciones.

- `TCPPort` es el TCP anunciado por el cliente clásico. El proceso de revisión usa
  el mismo número en UDP. Rechaza la coincidencia con `KadPort`.
- `Share` admite rutas de archivos que se quiere compartir explícitamente en la
  red de prueba. El proceso muestra sus enlaces y el enlace de nodo en la terminal.
  Una red con nombre no sustituye al control de acceso. Usar solo datos de prueba.
- Para un segundo nodo local, cambia los dos puertos de escucha y el directorio.
  Abre su URL, introduce el enlace del archivo y el del nodo emisor.
- Para probar un índice, arranca un tercer proceso con `"Index": true`. Incluye su
  enlace de nodo en `Indexes` al arrancar emisor y receptor. El receptor puede
  buscar por raíz sin introducir el enlace de nodo del emisor.
- Para buscar por nombre, el emisor debe activar `"PublishNames": true` y configurar al menos un índice. Se publican el nombre, tamaño, raíz y alias de archivos completos como metadatos firmados. Para buscar se usa la web o `GET /api/search?q=palabras` con la clave de revisión. La cola de la pestaña es secuencial y temporal. Cada parcial permanece en disco para reanudarlo mediante su enlace.
- El índice guarda `index.dat` y las exclusiones se guardan en `policy.dat` cuando se producen. Ambos usan la identidad y la red del directorio. Usa otro directorio al cambiar de red. Cierra con Ctrl+C para terminar el proceso de manera ordenada.
- `Sources` opcional contiene objetos con `URL` HTTPS y `Key` Ed25519 en base64
  de operadores de confianza. No se distribuye una lista predeterminada.
- La API requiere `Authorization: Bearer <clave de revisión>`. Un
  `POST /api/downloads` con `file`, `sources` e `hybrid` espera hasta terminar.
  `GET /api/downloads` lista raíces activas y `DELETE /api/downloads/{raíz}`
  interrumpe una descarga conservando el parcial.

## Qué queda por validar o implementar

- **Fase 4.** El perfil sirve SOURCE, KEYWORD y NOTE como índice sin ROUTER. Para ofrecer enrutamiento completo faltan los registros de extensiones de §10.3, su validación, la selección y contabilidad completa por sitio de §10.8 y las pruebas de carga. El anuncio automático se dirige a índices configurados. Quedan la rotación de relés entre familias, los cambios de red y la prueba con NAT independientes.
- **Fase 5.** Las piezas parciales pueden servirse si se proporcionan los valores y pruebas de sus rangos. La aplicación de prueba solo comparte archivos completos por configuración. Faltan el ensayo prolongado de colas, la reconexión de ofertas tras perder la sesión entre NAT distintos y el reintento automático con un tamaño alternativo cuando falla la hipótesis inicial. La API de revisión mantiene el tamaño indicado en el enlace. El flujo secuencial conserva el orden de escritura y no atribuye corrupción hasta demostrar el tamaño.
- **Fase 6.** La cola web es privada. El puente lee rangos de MyMule y guarda el resultado fuera de su cola. Quedan la integración en la interfaz clásica y la conexión de sus decisiones de red a las funciones de coexistencia. El proceso de ensayo abre su propio socket y exige un puerto distinto del de Kad clásico. Cambiar automáticamente el identificador clásico podría hacer perder créditos y vincular las dos identidades. No se ha modificado.
- **Fase 7.** Faltan una revisión independiente del código nuevo, la matriz de ejecución en Windows y macOS de esta revisión, las pruebas con eMuleQt y el visto bueno expreso del creador. No se ha iniciado ningún workflow remoto con este lote.
