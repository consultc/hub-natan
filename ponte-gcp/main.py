"""Ponte SEI-RJ do Hub do Natan (Cloud Run functions, região São Paulo).

O SEI-RJ não responde a servidores fora do Brasil (GitHub Actions roda nos EUA).
Esta função só busca páginas da CONSULTA PÚBLICA do SEI-RJ (md_pesq_processo_exibir.php) e devolve o HTML.
Qualquer outro endereço é recusado, então ela não serve como proxy aberto.
"""
import re
import urllib.request

import functions_framework

PERMITIDO = re.compile(r"^https://sei\.rj\.gov\.br/sei/modulos/pesquisa/md_pesq_processo_exibir\.php\?[A-Za-z0-9_\-]+$")


@functions_framework.http
def ponte(request):
    u = request.args.get("u", "")
    if not PERMITIDO.match(u):
        return ("Só links da consulta pública do SEI-RJ.", 400)
    req = urllib.request.Request(u, headers={"User-Agent": "Mozilla/5.0 (Hub do Natan; consulta SEI)"})
    try:
        with urllib.request.urlopen(req, timeout=50) as r:
            return (r.read(), 200, {"Content-Type": "text/html; charset=iso-8859-1"})
    except Exception as e:
        return (f"Falha ao abrir o SEI: {e}", 502)
