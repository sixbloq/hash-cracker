# Hash Cracker

**English** | [Español](README.es.md)

[![Tests](https://github.com/sixbloq/hash-cracker/actions/workflows/tests.yml/badge.svg)](https://github.com/sixbloq/hash-cracker/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Sin dependencias](https://img.shields.io/badge/dependencias-ninguna-brightgreen)
[![License: MIT](https://img.shields.io/badge/licencia-MIT-yellow.svg)](LICENSE)

Hash cracker **educativo** escrito en Python, sin dependencias externas. Muestra
cómo se recuperan contraseñas a partir de hashes rápidos probando candidatos:
nunca se "deshace" el hash, se compara.

> **Uso responsable**: úsalo solo con hashes que te pertenezcan o para los que
> tengas autorización. Atacar contraseñas de terceros es ilegal.

## Características

- **Diccionario** con wordlist propia o `stdin`.
- **Reglas de mutación** (`basic` y `full`): mayúsculas, leetspeak, inversión,
  sufijos numéricos, años...
- **Fuerza bruta** por longitud y charset configurables.
- **Ataques de máscara** al estilo hashcat (`?l?l?d?d`).
- **Sal** con posición prefijo/sufijo.
- **Multiproceso** con `--workers`.
- **Identificación automática** del algoritmo por longitud del hash.
- Varios hashes a la vez (agrupa algoritmos para no recalcular).
- Límite de candidatos para evitar ataques accidentales gigantes.
- Informe en texto o **JSON**.
- Solo biblioteca estándar (`hashlib`, `argparse`, `multiprocessing`...).

## Hashes soportados

Cualquier algoritmo rápido disponible en `hashlib`:

| Longitud hex | Algoritmos |
| --- | --- |
| 32 | `md5` |
| 40 | `sha1` |
| 56 | `sha224` |
| 64 | `sha256`, `sha3_256`, `blake2s` |
| 96 | `sha384` |
| 128 | `sha512`, `sha3_512`, `blake2b` |

Formatos como `$2b$` (bcrypt), `$6$` (sha512-crypt), `$argon2` o `$pbkdf2` se
identifican pero **no** se atacan: son KDF lentas a propósito (ver
[Por qué es educativo](#por-qué-es-educativo)).

## Instalación

Requiere Python 3.10 o superior.

```bash
git clone https://github.com/sixbloq/hash-cracker.git
cd hash-cracker
python -m hashcracker --help
```

Opcionalmente instala el comando `hashcracker`:

```bash
pip install -e .
```

Incluye una wordlist de ejemplo en `examples/wordlist-demo.txt`.

## Inicio rápido

```bash
# Identificar el tipo de hash
python -m hashcracker --identify 5f4dcc3b5aa765d61d8327deb882cf99

# Diccionario: MD5("password")
python -m hashcracker -w examples/wordlist-demo.txt 5f4dcc3b5aa765d61d8327deb882cf99

# Reglas: MD5("Password1")
python -m hashcracker -w examples/wordlist-demo.txt --rules basic 2ac9cb7dc02b3c0083eb70898e549b63

# Fuerza bruta: MD5("abc")
python -m hashcracker --brute --charset abc --max-length 3 900150983cd24fb0d6963f7d28e17f72

# Máscara: MD5("a1")
python -m hashcracker --mask '?l?d' 8a8bb7cd343aa2ad99b7d762030857a2

# Verificar una contraseña conocida
python -m hashcracker --compute password -a md5 5f4dcc3b5aa765d61d8327deb882cf99
```

Salida del ataque de diccionario:

```
Objetivo(s): 1 hash(es)
  - 5f4dcc3b5aa765d61d8327deb882cf99  [md5]
Ataque: diccionario (examples/wordlist-demo.txt), reglas: none | workers: 1

[+] 5f4dcc3b5aa765d61d8327deb882cf99  [md5]  contraseña: 'password'

Intentos: 3 | Tiempo: 0.00 s | Velocidad: 24,337 cand/s
```

## Modos de ataque

### Diccionario

```bash
python -m hashcracker -w wordlist.txt hash1 hash2 ...
cat wordlist.txt | python -m hashcracker -w - hash
```

### Reglas de mutación

Cada palabra del diccionario se transforma antes de probarla:

| Nivel | Transformaciones |
| --- | --- |
| `none` | La palabra tal cual |
| `basic` | Original, minúsculas, MAYÚSCULAS, Capitalizada, invertida y leetspeak; cada variante con sufijos comunes (`1`, `123`, `!`, `@`, `#`, años 2024–2026) |
| `full` | Todo lo de `basic` con todos los dígitos y más sufijos/años (2015–2026), incluyendo combinaciones leet + sufijo |

```bash
python -m hashcracker -w wordlist.txt --rules full <hash>
```

### Fuerza bruta

```bash
python -m hashcracker --brute --charset 'abc123' --min-length 1 --max-length 5 <hash>
```

Se generan todas las cadenas del charset entre ambas longitudes. El número de
combinaciones crece exponencialmente: `--max-candidates` (10M por defecto)
corta los accidentes y `--force` lo desactiva.

### Máscaras

```bash
python -m hashcracker --mask '?u?l?l?l?d?d' <hash>
```

| Símbolo | Significado |
| --- | --- |
| `?l` | `a-z` |
| `?u` | `A-Z` |
| `?d` | `0-9` |
| `?h` | `0-9a-f` |
| `?s` | símbolos |
| `?a` | todos los anteriores |
| `??` | un `?` literal |

### Sal

```bash
# sha256("secret" + "abc")
python -m hashcracker -w wordlist.txt --salt abc -a sha256 f6ba18...
# sha256("abc" + "secret")
python -m hashcracker -w wordlist.txt --salt abc --salt-position prefix -a sha256 ...
```

### Multiproceso

```bash
python -m hashcracker -w wordlist.txt -j 8 <hash>
```

Cada proceso prueba un bloque de candidatos. Con varios workers los intentos
contados incluyen el bloque completo en el que se encontró la contraseña.

## Referencia del CLI

| Opción | Descripción | Por defecto |
| --- | --- | --- |
| `HASH...` | Hash(es) a analizar; admite `etiqueta:hash` | — |
| `--hash-file ARCHIVO` | Un hash por línea (`#` comentarios) | — |
| `-a, --algorithm` | Algoritmo (`md5`, `sha256`, `blake2b`...) | detectado |
| `--identify` | Solo identificar el tipo de hash | — |
| `--compute PASSWORD` | Calcular el hash de `PASSWORD` y compararlo | — |
| `-w, --wordlist ARCHIVO` | Diccionario (`-` = stdin) | — |
| `--rules` | `none`, `basic` o `full` | `none` |
| `--brute` | Fuerza bruta por longitud | — |
| `--charset` | Caracteres de `--brute` | `a-z0-9` |
| `--min-length` / `--max-length` | Longitudes de `--brute` | `1` / `4` |
| `--mask MASCARA` | Máscara tipo `?l?d` | — |
| `--salt` / `--salt-position` | Sal y su posición (`prefix`/`suffix`) | — / `suffix` |
| `-j, --workers` | Procesos en paralelo | `1` |
| `--max-candidates` / `--force` | Límite de combinaciones | `10M` / no |
| `--json ARCHIVO` | Guardar el informe en JSON | — |

Códigos de salida: `0` si se encontró al menos una contraseña, `1` si no, `2` si
hubo un error de uso.

### Informe JSON

```json
{
  "generated_at": "2026-12-06T18:11:08",
  "attack": "dictionary",
  "rules": "none",
  "salt_used": false,
  "attempts": 3,
  "duration_seconds": 0.0001,
  "candidates_per_second": 26207.5,
  "results": [
    {
      "hash": "5f4dcc3b5aa765d61d8327deb882cf99",
      "label": null,
      "algorithm": "md5",
      "cracked": true,
      "password": "password"
    }
  ]
}
```

## Uso como biblioteca

```python
from hashcracker import Target, crack
from hashcracker.algorithms import compute_hash
from hashcracker.rules import apply_rules

target = Target(compute_hash("md5", "Password1"), "md5")

def candidates():
    for word in ["password", "admin"]:
        yield from apply_rules(word, "basic")

outcome = crack([target], candidates)
print(outcome.results[0].password)  # Password1
print(f"{outcome.attempts} intentos en {outcome.duration:.3f}s")
```

## ¿Por qué es educativo?

- **Un hash no es cifrado**: es una función de un solo sentido. No hay clave para
  "descifrarlo"; lo que hace esta herramienta es probar candidatos y comparar.
- **Diccionario y reglas**: la gente reutiliza patrones (`Password1`, `verano2026`).
  Las reglas modelan esos hábitos.
- **La sal importa**: `hash(contraseña)` permite tablas precomputadas y rainbow
  tables. `hash(contraseña + sal)` obliga a atacar cada hash por separado... pero
  no salva una contraseña débil.
- **Las KDF lentas son la defensa real**: bcrypt, scrypt y Argon2 están diseñadas
  para ser costosas. Por eso este proyecto no las ataca: la diferencia de
  velocidad es justamente la lección.
- **MD5/SHA1 están rotos** para usos de seguridad (colisiones conocidas): nunca
  los uses para contraseñas ni firmas.

La conclusión práctica: contraseñas largas y únicas, un gestor de contraseñas y
2FA protegen mucho más que "esconder" el algoritmo.

## Estructura del proyecto

```
hash-cracker/
├── hashcracker/
│   ├── algorithms.py   # algoritmos, cálculo de digests e identificación
│   ├── rules.py        # mutaciones de palabras
│   ├── masks.py        # expansión de máscaras y fuerza bruta
│   ├── cracker.py      # motor de prueba de candidatos (secuencial/paralelo)
│   ├── cli.py          # argumentos, modos, informe y JSON
│   └── __main__.py     # permite `python -m hashcracker`
├── examples/
│   └── wordlist-demo.txt
├── tests/
│   ├── test_algorithms.py
│   ├── test_rules.py
│   ├── test_masks.py
│   ├── test_cracker.py
│   └── test_cli.py
├── pyproject.toml
└── README.md
```

## Tests

```bash
python -m unittest discover -s tests -v
```

## Limitaciones

- Solo hashes rápidos de `hashlib`: no hay bcrypt, Argon2, crypt(3), NTLM/MD4.
- Sin GPU: mucho más lento que hashcat o John the Ripper.
- Las reglas son heurísticas propias, no equivalentes a las de John.
- El multiproceso usa `multiprocessing`; en Windows funciona con `spawn` pero
  es más lento de arrancar.
- Los hashes de 64 hex pueden ser `sha256`, `sha3_256` o `blake2s`: sin
  `--algorithm` se prueban todos los candidatos posibles por longitud.

## Aviso legal

Herramienta educativa para laboratorios, CTFs y auditorías autorizadas. No la
uses contra hashes de terceros sin permiso escrito. El autor no se hace
responsable del uso indebido.

## Licencia

MIT. Ver [LICENSE](LICENSE).
