#!/bin/bash
# Assina o pacote com um certificado deste Mac, para uso próprio.
#
# A assinatura ad-hoc muda a cada compilação, e o macOS passa a tratar o app
# como outro programa e pede de novo o Acesso Total ao Disco. Uma identidade
# fixa evita isso. Não substitui a assinatura de distribuição: sem hardened
# runtime, sem carimbo de tempo e sem notarização.
#
# Uso: tools/sign_local.sh <pacote.app> <identidade> <entitlements.plist>
set -euo pipefail

APP_PATH="$1"
IDENTITY="$2"
ENTITLEMENTS="$3"

codesign --force --entitlements "$ENTITLEMENTS" --sign "$IDENTITY" "$APP_PATH"
codesign --verify --strict --verbose=1 "$APP_PATH"
