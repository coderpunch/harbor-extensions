#!/usr/bin/env bash
# Run in a fresh Node builder. Neither package tree reaches the runtime image.
set -euo pipefail
export LC_ALL=C NG_CLI_ANALYTICS=false
version=$(sed -nE 's/^source_version=(v[0-9]+\.[0-9]+\.[0-9]+)$/\1/p' prepare.sh)
revision=$(sed -nE 's/^commit=([0-9a-f]{40})$/\1/p' prepare.sh)
[[ $version && $revision ]]
git clone --depth 1 --single-branch --branch "$version" https://github.com/goharbor/harbor.git upstream
[[ $(git -C upstream rev-parse HEAD) == "$revision" && $(cat upstream/VERSION) == "$version" ]]
mkdir -p evidence/{angular,swagger}
printf '%s\n' "$revision" > evidence/revision
cp -R upstream/src/portal angular
mv angular/app-swagger-ui swagger
cp upstream/api/v2.0/swagger.yaml angular/
echo '451dd9271f38420358703669149c7f89575050462f209e5d527a3503950d69cd  angular/package-lock.json' | sha256sum -c -
cp angular-lock.json angular/package-lock.json
for app in angular swagger; do
    (cd "$app" && git apply "../$app.patch")
done
sha256sum -c locks.sha256
for app in angular swagger; do
    (cd "$app" && npm ci --ignore-scripts --no-audit --no-fund)
    cp "$app/package-lock.json" "evidence/$app/"
done
(
    cd angular
    npm run postinstall
    npm run generate-build-timestamp
    npm run release
)
(cd swagger && npm run build)
sha256sum -c locks.sha256
mv angular/dist html
cp -R swagger/dist/. html/
cp swagger.json upstream/LICENSE html/
grep -q '</head>' html/index.html
sed -i 's|</head>|<link rel="stylesheet" href="/cp/panel.css"><script type="module" src="/cp/panel.js"></script></head>|' html/index.html
grep -q 'cp/panel.js' html/index.html
test -s html/swagger-ui.bundle.js
(cd html && find . -type f -print0 | sort -z | xargs -0 sha256sum) > evidence/SHA256SUMS
