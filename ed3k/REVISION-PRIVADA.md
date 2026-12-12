# ed3k en MyMule · revisión privada

**Prohibido publicar binarios con ed3k hasta que el creador haya validado la implementación.**
El trabajo permanece en la rama `ed3k`. La revisión se hace sobre el código fuente.
Sin etiquetas, releases, imágenes de contenedor ni artefactos binarios descargables.
El módulo raíz sigue sin importar ed3k.

## Qué se puede reproducir

La referencia de protocolo es el commit `6609a35e2637ce11ed8d4b198c8901e4479510a8`
de ed3k-spec. En este módulo, con la versión de Go de `go.mod`, se pueden
ejecutar las siguientes comprobaciones locales.

```sh
CGO_ENABLED=0 go vet -tags ed3k_review ./...
CGO_ENABLED=0 go test -count=1 -tags ed3k_review ./...
CGO_ENABLED=1 go test -race -count=1 -tags ed3k_review ./...
go mod verify
go run ./tools/upstream-sync -check
sh scripts/check-hybrid.sh
sh scripts/check-isolation.sh origin/master
```

Solo el detector de carreras necesita compilador C. La prueba híbrida crea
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
- `Sources` opcional contiene objetos con `URL` HTTPS y `Key` Ed25519 en base64
  de operadores de confianza. No se distribuye una lista predeterminada.
- La API requiere `Authorization: Bearer <clave de revisión>`. Un
  `POST /api/downloads` con `file`, `sources` e `hybrid` espera hasta terminar.
  `GET /api/downloads` lista raíces activas y `DELETE /api/downloads/{raíz}`
  interrumpe una descarga conservando el parcial.

## Límites que impiden dar por cerradas las fases

- **Red.** La caché guarda candidatos. El índice de registros sigue en memoria.
  El nodo implementa SOURCE, KEYWORD y NOTE. Faltan los demás tipos de registro
  obligatorios de §10.3 para actuar como ROUTER. El nodo no anuncia esa capacidad.
  Quedan la gestión completa de relays, los cambios de red y la verificación
  entre NAT reales. Las pruebas de tres nodos en loopback no validan redes externas.
- **Transferencia.** Las fuentes parciales necesitan un árbol conocido. Faltan
  la oferta de turno a clientes desconectados, la conservación de la plaza al
  cambiar de archivo y la gestión exhaustiva de avisos de bloques dañados de §12.3.
- **Coexistencia.** El puente obtiene rangos de la API local de MyMule. La
  descarga se completa en el directorio privado. No se modifica la cola clásica
  ni se integran sus pantallas. Siguen pendientes el socket UDP compartido, la
  identidad derivada y la coordinación de peers entre ambos protocolos (§14).
- **Validación.** Las comprobaciones locales son pruebas de desarrollo. Faltan
  una revisión independiente del código nuevo, pruebas contra eMuleQt y la
  validación expresa del creador. La interoperabilidad anterior de QUIC/RPK
  con OpenSSL y quinn no cubre estas capas.
