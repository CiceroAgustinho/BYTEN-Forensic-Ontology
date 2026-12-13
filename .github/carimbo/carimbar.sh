#!/usr/bin/env bash
# Registro de existência das publicações da BYTEN.
#
# Uso: bash .github/carimbo/carimbar.sh LISTA_DE_ENDERECOS PASTA_DESTINO
#
# Para cada endereço da lista (um por linha; linhas vazias e trechos após #
# são ignorados), baixa o arquivo publicado, grava SHA256SUMS.txt e obtém
# dois carimbos de tempo RFC 3161 sobre SHA256SUMS.txt, de autoridades
# independentes (Sigstore e DigiCert). Cada carimbo é conferido com
# "openssl ts -verify" antes de ser aceito; qualquer falha interrompe o
# processo sem gravar resultado parcial como válido.
#
# Variáveis opcionais (usadas nos testes locais):
#   SIGSTORE_TSA   padrão https://timestamp.sigstore.dev/api/v1/timestamp
#   DIGICERT_TSA   padrão http://timestamp.digicert.com
#   CA_SISTEMA     padrão /etc/ssl/certs/ca-certificates.crt
set -euo pipefail

LISTA="$(realpath "$1")"
PASTA="$2"
SIGSTORE_TSA="${SIGSTORE_TSA:-https://timestamp.sigstore.dev/api/v1/timestamp}"
DIGICERT_TSA="${DIGICERT_TSA:-http://timestamp.digicert.com}"
CA_SISTEMA="${CA_SISTEMA:-/etc/ssl/certs/ca-certificates.crt}"

mkdir -p "$PASTA/arquivos"
cd "$PASTA"

while IFS= read -r linha || [ -n "$linha" ]; do
    url="${linha%%#*}"
    url="$(printf '%s' "$url" | tr -d '[:space:]')"
    [ -z "$url" ] && continue
    nome="$(printf '%s' "${url#*://}" | tr '/:?&=' '_____')"
    curl -fsSL --retry 3 --max-time 120 "$url" -o "arquivos/$nome"
    printf '%s  %s\n' "$nome" "$url" >> ORIGEM.txt
done < "$LISTA"

( cd arquivos && sha256sum -- * > ../SHA256SUMS.txt )
openssl ts -query -data SHA256SUMS.txt -sha256 -cert -out SHA256SUMS.tsq

# Separa uma cadeia PEM em raiz (último certificado) e intermediários.
separar_cadeia() {
    python3 - "$1" "$2" "$3" <<'PY'
import re, sys
blocos = re.findall(r"-----BEGIN CERTIFICATE-----.+?-----END CERTIFICATE-----", open(sys.argv[1]).read(), re.S)
if len(blocos) < 2:
    sys.exit("cadeia com menos de dois certificados")
open(sys.argv[2], "w").write(blocos[-1] + "\n")
open(sys.argv[3], "w").write("\n".join(blocos[:-1]) + "\n")
PY
}

# Extrai os certificados contidos no carimbo e, se faltar o emissor do
# certificado da autoridade, busca-o pelo endereço "CA Issuers" (AIA).
certificados_do_carimbo() {
    local tsr="$1" saida="$2"
    openssl ts -reply -in "$tsr" -token_out -out "$saida.token.der"
    openssl pkcs7 -inform DER -in "$saida.token.der" -print_certs -out "$saida"
    rm -f "$saida.token.der"
}

completar_por_aia() {
    local pem="$1"
    local aia
    aia="$(openssl x509 -in "$pem" -noout -ext authorityInfoAccess 2>/dev/null \
        | sed -n 's/.*CA Issuers - URI:\(.*\)$/\1/p' | head -n 1)"
    [ -z "$aia" ] && return 1
    curl -fsSL --retry 3 "$aia" -o emissor.cer
    if ! openssl x509 -inform DER -in emissor.cer -out emissor.pem 2>/dev/null; then
        openssl x509 -in emissor.cer -out emissor.pem
    fi
    cat emissor.pem >> "$pem"
    rm -f emissor.cer emissor.pem
}

# Autoridade 1: Sigstore (cadeia publicada pela própria autoridade).
curl -fsS --retry 3 -H "Content-Type: application/timestamp-query" \
    --data-binary @SHA256SUMS.tsq "$SIGSTORE_TSA" -o SHA256SUMS.sigstore.tsr
curl -fsS --retry 3 "$SIGSTORE_TSA/certchain" -o sigstore-cadeia.pem
separar_cadeia sigstore-cadeia.pem sigstore-raiz.pem sigstore-intermediarios.pem
openssl ts -verify -in SHA256SUMS.sigstore.tsr -queryfile SHA256SUMS.tsq \
    -CAfile sigstore-raiz.pem -untrusted sigstore-intermediarios.pem

# Autoridade 2: DigiCert (raiz presente no repositório de confiança do sistema).
curl -fsS --retry 3 -H "Content-Type: application/timestamp-query" \
    --data-binary @SHA256SUMS.tsq "$DIGICERT_TSA" -o SHA256SUMS.digicert.tsr
certificados_do_carimbo SHA256SUMS.digicert.tsr digicert-certificados.pem
if ! openssl ts -verify -in SHA256SUMS.digicert.tsr -queryfile SHA256SUMS.tsq \
        -CAfile "$CA_SISTEMA" -untrusted digicert-certificados.pem 2>/dev/null; then
    completar_por_aia digicert-certificados.pem
    openssl ts -verify -in SHA256SUMS.digicert.tsr -queryfile SHA256SUMS.tsq \
        -CAfile "$CA_SISTEMA" -untrusted digicert-certificados.pem
fi

openssl ts -reply -in SHA256SUMS.sigstore.tsr -text > SHA256SUMS.sigstore.txt
openssl ts -reply -in SHA256SUMS.digicert.tsr -text > SHA256SUMS.digicert.txt

cat > COMO-CONFERIR.txt <<'TXT'
Conferência independente desta pasta (requer OpenSSL):

1. Integridade dos arquivos:
   cd arquivos && sha256sum -c ../SHA256SUMS.txt

2. Carimbo Sigstore sobre SHA256SUMS.txt:
   openssl ts -verify -data SHA256SUMS.txt -in SHA256SUMS.sigstore.tsr -CAfile sigstore-raiz.pem -untrusted sigstore-intermediarios.pem

3. Carimbo DigiCert sobre SHA256SUMS.txt:
   openssl ts -verify -data SHA256SUMS.txt -in SHA256SUMS.digicert.tsr -CAfile /etc/ssl/certs/ca-certificates.crt -untrusted digicert-certificados.pem

4. Atestação de proveniência de cada arquivo (GitHub CLI):
   gh attestation verify arquivos/NOME_DO_ARQUIVO -R CiceroAgustinho/BYTEN-Forensic-Ontology

A data e a hora de cada carimbo estão em SHA256SUMS.sigstore.txt e
SHA256SUMS.digicert.txt (campo Time stamp). ORIGEM.txt relaciona cada
arquivo ao endereço de onde foi obtido.
TXT

echo "Carimbos conferidos em $(pwd)"
