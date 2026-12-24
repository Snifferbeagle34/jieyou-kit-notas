#!/usr/bin/env python3
"""Compara segundas etapas de Jieyou ya desofuscadas (por ejemplo, con webcrack).

Uso: python3 comparar_etapas.py m7t3:a.js m7kd:b.js vvdn:c.js

Iguala el prefijo de cada instalación y numera las variables ofuscadas por orden
de aparición. Solo lee los archivos como texto: no ejecuta nada del kit.
"""
import difflib
import re
import sys


def normalizar(prefijo, ruta):
    with open(ruta, encoding="utf-8") as f:
        texto = re.sub(re.escape(prefijo), "PFX", f.read(), flags=re.I)
    nombres = {}
    return re.sub(r"_0x[0-9a-f]+",
                  lambda m: nombres.setdefault(m.group(), f"v{len(nombres)}"),
                  texto).splitlines()


def main(args):
    if len(args) < 2 or any(":" not in a for a in args):
        sys.exit(__doc__)
    muestras = [(a, normalizar(*a.split(":", 1))) for a in args]
    base_nombre, base = muestras[0]
    for nombre, lineas in muestras[1:]:
        distintas = sum(max(i2 - i1, j2 - j1) for op, i1, i2, j1, j2 in
                        difflib.SequenceMatcher(None, base, lineas, autojunk=False).get_opcodes()
                        if op != "equal")
        print(f"{base_nombre} / {nombre}: {distintas} línea(s) distinta(s) de {len(base)}")


if __name__ == "__main__":
    main(sys.argv[1:])
