# MyMule y ed3k · Propuesta de prueba privada

13 de diciembre de 2026 · Código de referencia local `ecd10392f5d429f4233480f7cc1bf27f395e3a2c`

## Mensaje propuesto

Hola,

Ya tenemos una implementación en Go que podemos probar contigo en una red privada. Sigue separada del cliente clásico. Mantenemos el compromiso de no distribuir ningún binario con ed3k hasta que hayas revisado y validado la implementación.

¿Podemos acordar una prueba con tu versión de eMuleQt? Nos gustaría empezar por una conexión en cada sentido, comprobar la identidad de ambos extremos y el intercambio de Hello, y transferir un archivo de prueba que podamos verificar independientemente. Después probaríamos la búsqueda por índice, las colas y la conexión entre dos redes con NAT diferentes.

Hemos trabajado sobre el borrador 0.2, versión de cable 1, revisión `6609a35`. ¿Es la que quieres que usemos? Nos vendrían bien la versión del cliente de referencia, un enlace de nodo de prueba, el nombre de la red de ensayo y una franja horaria. Podemos facilitarte un parche de texto sobre la rama ed3k para que revises el código antes de la sesión. Las claves privadas y las credenciales de las API se quedan en cada equipo.

Gracias.

## Qué se puede comprobar ahora

El trabajo se basa en la [especificación fijada](https://github.com/ed3k-protocol/ed3k-spec/blob/6609a35e2637ce11ed8d4b198c8901e4479510a8/Protocol.md). El perfil de ensayo usa clientes y un índice privado que acepta SOURCE, KEYWORD y NOTE. El índice no anuncia ROUTER. La publicación del nombre de cada archivo requiere activar `PublishNames`.

| Área | Comprobación disponible |
| --- | --- |
| Transporte | QUIC v1, TLS 1.3, autenticación mutua con claves públicas crudas Ed25519, perfil de datagramas y Hello |
| Búsqueda | Anuncios de fuente ligados a la conexión y metadatos firmados. Recuperación del índice tras reiniciar. Búsqueda normalizada y filtrado por palabras |
| Transferencias | Descargas multifuente y reanudables, pruebas BLAKE3 por rango, fuentes parciales, cambio de archivo, SlotOffer y aviso BadBlock |
| Coexistencia | Lectura de rangos de la API local de MyMule y comprobación final del alias eD2K. Pruebas separadas del identificador derivado, la selección de protocolo y el reparto de UDP |

Los ensayos locales usan implementaciones de MyMule en ambos extremos. La interoperabilidad anterior con OpenSSL y quinn/rustls solo cubre el perfil de transporte. La revisión de un tercero y las pruebas con eMuleQt siguen pendientes.

## Reproducir la prueba local sin distribuir ejecutables

En un clon de MyMule, partir de la [base de código fuente](https://github.com/i234dev/MyMule/tree/561a98b52aa64dea129ee080a5e467a98a60027a) y aplicar el parche de revisión desde la raíz. Si se usa directamente el árbol revisado, empezar en `cd ed3k`. Se requiere Go 1.27.5.

```sh
git apply --check /ruta/al/mymule-ed3k.patch
git apply /ruta/al/mymule-ed3k.patch
cd ed3k
CGO_ENABLED=0 go test -count=1 -v -run '^TestPrivateReview$' ./review
CGO_ENABLED=0 go test -count=1 ./kad ./nat ./transfer ./node
sh scripts/check-hybrid.sh
```

[La prueba de revisión](review/restart_test.go) genera 5.000.000 de bytes aleatorios, registra el archivo y reinicia el índice. Un receptor nuevo busca por nombre sin enlace de origen. Se contrastan los bytes, la raíz BLAKE3 y el alias eD2K. Repite el recorrido en IPv4 e IPv6 locales si ambos están disponibles.

## Sesión con eMuleQt

Utilizar datos desechables, identidades nuevas y una red de prueba acordada. El nombre de red por sí solo no controla el acceso. Limitar UDP a los participantes y mantener la web y la API en loopback. Las [instrucciones de arranque](REVISION-PRIVADA.md) indican cómo imprimir los enlaces públicos de prueba. Acordar por separado si la versión de referencia permite redes con nombre.

| Orden | Prueba conjunta | Criterio de aceptación |
| --- | --- | --- |
| 1 | MyMule inicia la sesión y después eMuleQt la inicia | Ambos reconocen el ID esperado, negocian el perfil acordado e intercambian Hello. Un ID equivocado no da acceso a archivos |
| 2 | Transferencia directa en ambos sentidos | Mismo tamaño, contenido, raíz y alias. Incluir un archivo de 5.000.000 de bytes y uno de 9.728.000 para comprobar el límite exacto de parte eD2K |
| 3 | Búsqueda por nombre y por raíz | El archivo se encuentra sin pasar el enlace del emisor. Los registros firmados se validan y los caducados desaparecen |
| 4 | Interrumpir, reanudar y cambiar de archivo | Se recupera el contenido íntegro, se respetan los turnos y una petición de archivo inexistente conserva la plaza |
| 5 | Repetir desde dos redes con NAT distintos | Registrar las familias IP, el resultado de ReachTest, la reserva de relay, Punch y el ID del extremo que entrega el archivo por la conexión directa |

Por cada ensayo, anotar las revisiones exactas, el iniciador, la hora UTC, el resultado y el primer mensaje que difiera. Si hay una discrepancia, guardar un ejemplo mínimo con datos de prueba. No incluir tokens, claves privadas ni direcciones personales. Pedir la validación expresa sobre la revisión concreta una vez resueltas las diferencias.
