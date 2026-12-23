---
title: "Open redirect: cómo validar returnTo sin dejar huecos"
description: Por qué fallan las comprobaciones más habituales y una función corta que resiste los trucos conocidos.
date: 2026-12-23 08:30:00 +0100
categories: [Guías]
tags: [open-redirect, javascript, desarrollo-seguro]
image:
  path: /assets/img/posts/2026-12-23-validar_returnto.jpg
  alt: Dirección con un parámetro returnTo que apunta a otro sitio
---

Casi todas las aplicaciones con inicio de sesión tienen un parámetro parecido a `returnTo`, `next` o `redirect_uri`. Sirve para devolverte a la página en la que estabas. Si el servidor acepta cualquier valor, también sirve para enviar a alguien a una web falsa desde un enlace que empieza por tu dominio.

En [GET Based Open Redirect in Bugcrowd](/posts/bugcrowd_redirect/) conté cómo se busca este fallo. Aquí va la otra mitad: cómo evitarlo al programar.

## Las comprobaciones que parecen suficientes

Supongamos que la aplicación vive en `https://app.ejemplo.com`. Estas tres validaciones son muy comunes. Con cualquiera de estos valores, el navegador acaba en un servidor que no es el tuyo:

| Comprobación | Valor que la supera |
|:--|:--|
| Empieza por `/` | `//otro-sitio.com` |
| Empieza por `/` | `/\otro-sitio.com` |
| Empieza por `https://app.ejemplo.com` | `https://app.ejemplo.com.otro-sitio.com` |
| Empieza por `https://app.ejemplo.com` | `https://app.ejemplo.com@otro-sitio.com` |
| Contiene `app.ejemplo.com` | `https://otro-sitio.com/?app.ejemplo.com` |

El problema de fondo es el mismo: el código compara texto y el navegador interpreta una URL. Cada uno entiende algo distinto.

- Dos barras al principio significan «mismo protocolo, otro servidor».
- En `http` y `https`, el navegador trata la barra invertida como una barra normal.
- Lo que va antes de una `@` es un nombre de usuario, no el dominio.

## Interpretar la URL como lo hará el navegador

La solución es dejar de mirar el texto. Se construye la URL con el mismo estándar que usa el navegador y se compara el origen completo: protocolo, dominio y puerto.

```javascript
const ORIGEN = 'https://app.ejemplo.com';

function destinoSeguro(valor, porDefecto = '/') {
  const inicio = new URL(porDefecto, ORIGEN).href;
  if (typeof valor !== 'string') return inicio;

  let url;
  try {
    url = new URL(valor, ORIGEN);
  } catch {
    return inicio;
  }

  return url.origin === ORIGEN ? url.href : inicio;
}
```

El segundo argumento de `new URL` permite aceptar rutas relativas como `/panel?vista=mes`. Todo lo que apunte fuera, incluido `javascript:`, tiene otro origen y termina en la página de inicio.

## La trampa de devolver solo la ruta

Es tentador terminar la función así, para que la redirección sea siempre relativa:

```javascript
return url.pathname + url.search + url.hash; // no lo hagas
```

Prueba con el valor `/.//otro-sitio.com`. Su origen es correcto, así que pasa la comprobación. Pero al normalizar la ruta, `pathname` vale `//otro-sitio.com`. Si envías eso en la cabecera `Location`, el navegador sale de tu dominio.

Por eso la función devuelve `url.href`, la dirección completa que ya se ha comprobado. **Valida y usa el mismo valor**: si lo transformas después, tienes que volver a validarlo.

## Cómo probarlo

Una lista corta de casos evita que el fallo vuelva dentro de seis meses:

```javascript
const fuera = [
  '//otro-sitio.com',
  '/\\otro-sitio.com',
  '/\t/otro-sitio.com',
  'https://app.ejemplo.com.otro-sitio.com',
  'https://app.ejemplo.com@otro-sitio.com',
  'http://app.ejemplo.com/',
  'javascript:alert(1)',
];

for (const valor of fuera) {
  console.assert(destinoSeguro(valor) === ORIGEN + '/', valor);
}

console.assert(destinoSeguro('/panel?vista=mes') === ORIGEN + '/panel?vista=mes');
console.assert(new URL(destinoSeguro('/.//otro-sitio.com')).origin === ORIGEN);
```

Si no aparece ningún aviso en la consola, todo va bien.

## Cuando puedas, evita la URL

Si solo hay unos pocos destinos posibles, no necesitas recibir una dirección. Acepta un nombre y búscalo en una lista:

```javascript
const DESTINOS = new Map([
  ['panel', '/panel'],
  ['facturas', '/facturas'],
]);

const destino = DESTINOS.get(req.query.next) ?? '/';
```

Así no hay nada que interpretar. Es también la primera recomendación de la [guía de OWASP sobre redirecciones](https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html): no aceptar la URL del usuario si se puede evitar.

## Para llevar

1. No compares direcciones como texto.
2. Interpreta la URL y compara el origen entero.
3. Redirige al valor que has validado, sin modificarlo.
4. Guarda los casos trampa como pruebas automáticas.
