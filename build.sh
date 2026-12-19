set -eu
curl -fsSL --retry 4 https://codeload.github.com/openpgpjs/openpgpjs/tar.gz/12bc9727adc966444b802ea7d482b640dc9ed825 -o source.tgz
echo '6bd08ec6cc96848743bd33120b3d14400246ce086f8b2c732a321e8cc903115f  source.tgz' | sha256sum -c -
mkdir upstream
tar -xf source.tgz -C upstream --strip-components=1
cd upstream
npm install -g npm@12.2.3 --ignore-scripts
npm ci --ignore-scripts --no-audit --no-fund
npm run build -- --config-build-only=node
