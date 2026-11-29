# Práctica 3
*Realizada por Álvaro Íñigo Romillo y Matteo Artuñedo González, del grupo 130_1*

A continuación se mencionarán las funcionalidades desarrolladas y las comprobaciones realizadas:

## Normativa de entrega cumplida en su totalidad: Realizado 
Varias relecturas del enunciado y revisión del archivo subido a Moodle.
    
## Recibir y enviar datagramas UDP sin opciones IP ni fragmentación.
Para esta prueba, hemos tomado una topología básica de dos hosts (h1 y h2) y hemos enviado un datagrama UDP (cuyo contenido y puerto destino correspondían a una petición DNS) desde h1 a h2. En la imagen "./capturas/1.4.png" se observa que, tras una resolución ARP inicial, el host 1 con ip 10.0.0.1 envía a h2 el mensaje, con los campos de la cabecera UDP correctamente escritos, así como los de la cabecera IP (se ha usado la validación de checksum de Wireshark para verificar su corrección).

## Enviar datagramas UDP sin opciones y con fragmentación.
Esta prueba funciona correctamente tal y como se puede observar en la captura "./capturas/udp_sinopc_confrag.png".

## Enviar datagramas UDP sin fragmentación y con opciones IP.
La captura "./capturas/1.7.png" muestra una prueba en la que h2 envía un datagrama UDP a h1 con opciones. Contrastando con el apartado de envío sin opciones ni fragmentación, se aprecia que el tamaño total es mayor debido a que la cabecera IP ahora ocupa 32 bytes en lugar de ocupar 20.

# Enviar datagramas UDP con fragmentación y opciones IP.
Se han realizado dos pruebas para este caso, variando el MTU para cada una. En la captura "./capturas/1.8.png" se muestra el envío desde h2 hasta h1 de un datagrama UDP que tiene como contenido el del archivo "./datagrama.txt"  (que excede los 3000 caracteres). Puesto que el MTU estándar de la interfaz es 1500, nuestro datagrama UDP exige que se fragmente el paquete IP. En la captura apreciamos que el primer paquete tiene offset 0 y el segundo 1464 (1500 - 32 bytes de cabecera con opciones = 1468 -> se trunca a 1464 por trabajar con palabras de 8 bytes). El tercer paquete muestra un mensaje de error porque Wireshark lo interpreta como una resolución DNS aunque realmente no lo sea. 

Para la segunda captura, "./capturas/1.9.png", modificamos el MTU de la interfaz a 658 y enviamos el mismo datagrama. Esta vez, se enviaron 5 paquetes IP, con offsets que son múltiplos de 624 (658-32=626 -> 624 múltiplo de 8). De nuevo se ve que los identificadores se mantienen y el texto del primer paquete se imprime en la terminal de h1 (a la izquierda).

Cabe recalcar que en la captura "./capturas/1.8.png", anteriormente se había ejecutado el mismo comando con el MTU de 658 y se observa que, al ejecutarlo ahora con MTU 1500, se imprime más texto por terminal del archivo datagrama.txt en comparación.

## Enviar datagramas UDP fuera de la subred actual.
En la captura "./capturas/3.png", se muestra cómo se ejecuta el programa desde h1 con una dirección IP que se encuentra fuera de la subred. Por este motivo, el host solicita al default gateway (10.0.0.3) su dirección MAC para enviarleel datagrama y usa su dirección MAC para la cabecera Ethernet del datagrama UDP.

## Enviar y recibir correctamente mensajes ICMP sin opciones IP ni fragmentaciones
Para esto se han realizado varias pruebas.

En la captura "./capturas/2.7.png" se muestra el envío de un mensaje ICMP desde h1 a h2, sin usar opciones. Se ve cómo en Wireshark aparece el request de h1 y acto seguido se muestran dos replies: uno del sistema operativo (con longitud 54 y TTL 64) y otro de nuestro programa (que tiene longitud 60 y TTL=40, igual que el request).

## Enviar y recibir correctamente mensajes ICMP con opciones IP.
La captura "./capturas/2.8.png" muestra esto mismo añadiendo opciones. En esta prueba los paquetes tienen tamaño 66, mientras que en la anterior tenían tamaño 60. Sin embargo, la diferencia en la cabecera IP es de 12 bytes. Esto se explica por el hecho de que el protocolo Ethernet exige un tamaño mínimo de 64 bytes para los frames (los 4 últimos tienen que ver con el código de final de mensaje que Wireshark no muestra).

Si esto se hace mediante el comando ping estándar, tal y como se muestra en la captura "./capturas/4.png", se observa que el propio comando muestra que la respuesta está duplicada, de nuevo viendo que nuestro programa devuelve una respuesta con TTL=40.

## Enviar y recibir mensajes ICMP con un tamaño determinado
En la imagen "./capturas/icmp_size.png" se observa el resultado de enviar un mensaje ICMP con un tamaño fijo de 200. Se ve que los datos efectivamente ocupan 200 bytes y se corresponden con el abecedario escrito en bucle hasta ocupar el tamaño completo.
