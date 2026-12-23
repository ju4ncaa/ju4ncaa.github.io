---
title: Cómo escribir un informe de bug bounty que se entienda a la primera
description: La estructura, los errores que retrasan una respuesta y una plantilla lista para copiar.
date: 2026-12-23 08:00:00 +0100
categories: [Guías]
tags: [bugbounty, informes, cvss]
image:
  path: /assets/img/posts/2026-12-23-informe_bug_bounty.jpg
  alt: Informe con el título, los pasos y el impacto señalados
---

Quien recibe tu informe no estaba contigo cuando encontraste el fallo. Tiene que entenderlo, repetirlo y decidir si es grave, normalmente con muchos otros informes en la cola. Un buen informe le ahorra preguntas.

Para los ejemplos uso una tienda inventada en la que se pueden leer pedidos de otras personas. Es el mismo caso que puedes probar en la [portada](/).

## El título: qué falla, dónde y qué permite

El título es lo primero que se lee y, a veces, lo único que se ve en una lista.

- **Poco útil:** `IDOR en la API`
- **Mejor:** `IDOR en GET /api/pedidos/{id} permite leer la dirección de cualquier cliente`

La fórmula es sencilla: tipo de fallo, lugar exacto y consecuencia.

## El resumen: tres frases

Explica la causa, lo que hace falta para aprovecharla y el resultado:

> El endpoint devuelve cualquier pedido a partir de su número sin comprobar a quién pertenece. Basta con una cuenta normal. Cambiando el número se obtienen el nombre y la dirección de otros clientes.

Si alguien solo lee esto, ya debería saber de qué va el informe.

## Los pasos: que se puedan repetir sin pensar

Escríbelos numerados, con una acción en cada paso y diciendo qué se ve al final. No des nada por hecho: indica qué cuentas hacen falta y con qué permisos.

1. Crea dos cuentas, A y B, y haz un pedido con cada una.
2. Inicia sesión con la cuenta A.
3. Envía la petición `GET /api/pedidos/{id}` con el número del pedido de B.
4. La respuesta es `200 OK` e incluye el nombre y la dirección de B.

Antes de enviarlo, sigue tus propios pasos desde cero en una ventana privada. Es la forma más rápida de descubrir lo que falta.

> Usa siempre dos cuentas tuyas. Para demostrar un IDOR no hace falta abrir datos de personas reales, y hacerlo puede dejarte fuera de las normas del programa.
{: .prompt-warning }

## El impacto: lo que has demostrado

Esta es la parte en la que más fácil resulta exagerar. Separa lo que has comprobado de lo que crees posible:

- **Demostrado:** cualquier usuario puede leer el nombre y la dirección de otro cliente.
- **Posible, sin comprobar:** si los números son consecutivos, se podrían recorrer todos los pedidos.

Decir «no lo he probado para no afectar a otros usuarios» te da más credibilidad que un «compromiso total del sistema» que nadie puede verificar.

## La gravedad: un vector, no una opinión

CVSS obliga a justificar cada parte de la nota. En el ejemplo, el ataque llega por red, es fácil, necesita una cuenta normal, no requiere que la víctima haga nada y expone una parte limitada de los datos:

```
CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:L/I:N/A:N
```

El resultado es 4,3, gravedad media. Puedes calcular el tuyo con la [calculadora CVSS](/herramientas/#cvss) y consultar cada métrica en la [especificación de FIRST](https://www.first.org/cvss/v3.1/specification-document). Comprueba antes las normas del programa, porque algunos usan su propia escala.

## La solución: concreta y breve

No hace falta conocer su código. Di qué comprobación falta y dónde debería estar:

> Antes de devolver el pedido, comprobar en el servidor que pertenece al usuario de la sesión. Usar identificadores difíciles de adivinar ayuda, pero no sustituye a esa comprobación.

## Plantilla

```markdown
# [Tipo de fallo] en [lugar] permite [consecuencia]

**Activo:**
**Gravedad:**
**Vector:**

## Resumen
Qué falla, qué hace falta y qué se consigue.

## Pasos para reproducirlo
1.
2.
3.

## Impacto
Demostrado:
Posible, sin comprobar:

## Solución propuesta
```

Si prefieres rellenar campos, el [generador de informes](/herramientas/#informe) produce este mismo formato.

## Antes de enviarlo

- El activo está dentro del alcance del programa.
- Los pasos funcionan desde cero.
- Las capturas no muestran tokens, contraseñas ni datos de otras personas.
- El impacto se limita a lo que has demostrado.
- No vas a publicar nada hasta tener permiso.
