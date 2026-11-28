#!/bin/sh
# Builds the page into dist/: the five files the server hands out.
#   index.html    the page
#   app.css       manager.css + ko.css
#   app.js        the page: app/*.mjs + the board client (core/board-http.mjs)
#   ceremony.js   the ceremony algorithm: core/ko1.mjs + ceremony.mjs + verify.mjs + device.mjs (no SDK, no DOM)
#   hem-sdk.js    vendor/hem-sdk/hem-sdk.browser.js byte for byte (hem-sdk-js, commit in vendor/hem-sdk/VERSION)
# app.js imports ceremony.js and hem-sdk.js; ceremony.js imports nothing. Not minified: readable for review.
# Needs Node and the npm registry (esbuild, pinned below); the server itself has no npm dependencies.
set -eu
cd "$(dirname "$0")"
ESBUILD=${ESBUILD:-npx --yes esbuild@0.25.0}
OPTS="--bundle --format=esm --target=es2022 --legal-comments=none --log-level=warning"
rm -rf dist
mkdir dist
echo "export * from './core/ko1.mjs'; export * from './core/ceremony.mjs'; export * from './core/verify.mjs'; export * from './core/device.mjs';" |
  $ESBUILD $OPTS --sourcefile=ceremony.js --outfile=dist/ceremony.js
$ESBUILD app/main.mjs $OPTS --external:/hem-sdk.js --external:/ceremony.js --outfile=dist/app.js
cat app/manager.css app/ko.css > dist/app.css
cp vendor/hem-sdk/hem-sdk.browser.js dist/hem-sdk.js
cp app/index.html dist/index.html
ls -l dist
