#!/bin/bash
# Ручна збірка без Gradle/AndroidX (як у mir-rion-client).
# TDLib: готові arm64 .so + TdApi.java/Client.java з EasyTDlib (бінарники заявлені як з TGX-Android/tdlib).
#
# Два варіанти з одного коду:
#   ./build.sh basic   — «Калькулятор»,  app.calculator.basic, calculator-0.4.apk
#   ./build.sh plus    — «Калькулятор+», app.calculator.plus,  calculator-plus-0.4.apk
#     (друга копія для тесту другого акаунта на тому самому телефоні:
#      інший пакет, назва й бірюзова «=» на іконці, решта ідентично)
set -e
cd "$(dirname "$0")"
VARIANT="${1:-basic}"
case "$VARIANT" in
  basic) PKG="app.calculator.basic"; APP_NAME="Калькулятор";  OUT="calculator-0.4.apk" ;;
  plus)  PKG="app.calculator.plus";  APP_NAME="Калькулятор+"; OUT="calculator-plus-0.4.apk" ;;
  *) echo "usage: ./build.sh [basic|plus]"; exit 1 ;;
esac
VERSION_CODE=7
VERSION_NAME=0.4
echo "=== variant: $VARIANT ($PKG, $APP_NAME, $VERSION_NAME) -> $OUT ==="
export JAVA_HOME="${JAVA_HOME:-$(dirname "$(dirname "$(readlink -f "$(command -v java)")")")}"
export PATH=$JAVA_HOME/bin:$PATH
SDK="${ANDROID_SDK_ROOT:-${ANDROID_HOME:-$HOME/Android/Sdk}}"
BT=$SDK/build-tools/34.0.0
AJ=$SDK/platforms/android-34/android.jar
KOTLINC="${KOTLINC:-kotlinc}"
STDLIB="${KOTLIN_STDLIB:-$(dirname "$(dirname "$(readlink -f "$(command -v kotlinc)")")")/lib/kotlin-stdlib.jar}"
rm -rf build-manual
mkdir -p build-manual/dex build-manual/td-classes build-manual/gen build-manual/r-classes

[ -f app/src/main/res/mipmap-xxxhdpi/ic_launcher.png ] || python3 tools/make_icons.py
echo "=== variant manifest + resources ==="
python3 - "$VARIANT" "$PKG" "$APP_NAME" <<'PY'
import colorsys, os, shutil, sys
variant, pkg, app_name = sys.argv[1], sys.argv[2], sys.argv[3]
# Маніфест: пакет варіанта; Activity — повним ім'ям класу (код спільний).
man = open('app/src/main/AndroidManifest.xml', encoding='utf-8').read()
man = man.replace('package="app.calculator.basic"', 'package="%s"' % pkg)
open('build-manual/AndroidManifest.xml', 'w', encoding='utf-8').write(man)
# Ресурси: копія дерева, назва застосунку варіанта.
shutil.copytree('app/src/main/res', 'build-manual/variant-res')
sp = 'build-manual/variant-res/values/strings.xml'
s = open(sp, encoding='utf-8').read().replace('>Калькулятор<', '>%s<' % app_name)
open(sp, 'w', encoding='utf-8').write(s)
# Іконка plus: помаранчева «=» стає бірюзовою (hue-зсув, тінь/згладжування зберігаються).
if variant == 'plus':
    from PIL import Image
    for root, _dirs, files in os.walk('build-manual/variant-res'):
        for f in files:
            if f.startswith('ic_launcher') and f.endswith('.png'):
                p = os.path.join(root, f)
                im = Image.open(p).convert('RGBA')
                px = []
                for r, g, b, a in im.getdata():
                    h, sat, v = colorsys.rgb_to_hsv(r/255, g/255, b/255)
                    if a > 0 and sat > 0.35 and 0.02 < h < 0.14:  # помаранчевий діапазон
                        r2, g2, b2 = colorsys.hsv_to_rgb(0.485, sat*0.73, v*0.58)  # приглушена бірюза ~#2E8B84
                        px.append((round(r2*255), round(g2*255), round(b2*255), a))
                    else:
                        px.append((r, g, b, a))
                im.putdata(px)
                im.save(p)
print('variant files ready:', pkg, app_name)
PY

echo "=== compile TDLib Java bindings ==="
javac -encoding UTF-8 -source 8 -target 8 -cp $AJ -d build-manual/td-classes \
  app/src/main/java/org/drinkless/tdlib/Client.java \
  app/src/main/java/org/drinkless/tdlib/TdApi.java \
  app/src/main/java/androidx/annotation/IntDef.java \
  app/src/main/java/androidx/annotation/Nullable.java
(cd build-manual/td-classes && jar cf ../td.jar .)
echo "=== resources + R.java ==="
$BT/aapt2 compile --dir build-manual/variant-res -o build-manual/res.zip
$BT/aapt2 link -o build-manual/unsigned.apk -I $AJ \
  --manifest build-manual/AndroidManifest.xml \
  --min-sdk-version 28 --target-sdk-version 33 \
  --version-code $VERSION_CODE --version-name $VERSION_NAME \
  --java build-manual/gen build-manual/res.zip
javac -encoding UTF-8 -source 8 -target 8 -d build-manual/r-classes $(find build-manual/gen -name '*.java')
(cd build-manual/r-classes && jar cf ../r.jar .)
echo "=== compile Kotlin ==="
$KOTLINC -cp $AJ:build-manual/td.jar:build-manual/r.jar -jvm-target 1.8 -d build-manual/classes.jar \
  $(find app/src/main/java/app -name '*.kt')
echo "=== dex ==="
$BT/d8 --lib $AJ --min-api 28 --output build-manual/dex \
  build-manual/classes.jar build-manual/td.jar build-manual/r.jar $STDLIB
ls -lh build-manual/dex
(cd build-manual/dex && zip -q ../unsigned.apk classes*.dex)
zip -q build-manual/unsigned.apk -r app/src/main/jniLibs
# jniLibs у zip мають лежати як lib/<abi>/*.so; resources.arsc ОБОВ'ЯЗКОВО ZIP_STORED
python3 - <<'PY'
import zipfile, shutil
src='build-manual/unsigned.apk'; dst='build-manual/with-libs.apk'
zin=zipfile.ZipFile(src); zout=zipfile.ZipFile(dst,'w')
for item in zin.infolist():
    data=zin.read(item.filename)
    name=item.filename
    if name.startswith('app/src/main/jniLibs/'):
        name='lib/'+name[len('app/src/main/jniLibs/'):]
    ct=zipfile.ZIP_STORED if name=='resources.arsc' else zipfile.ZIP_DEFLATED
    zout.writestr(name,data,compress_type=ct)
zout.close(); zin.close(); shutil.move(dst,src)
PY
$BT/zipalign -f -p 4 build-manual/unsigned.apk build-manual/aligned.apk
# Підпис власним ключем збірника. Якщо release.keystore немає — створюється локально
# (пароль із KEYSTORE_PASSWORD, за замовчуванням changeit; для релізу задайте свій).
# Ключ і пароль НІКОЛИ не комітяться (див. .gitignore).
KEYSTORE="${KEYSTORE:-release.keystore}"
if [ ! -f "$KEYSTORE" ]; then
  echo "=== generating local signing keystore: $KEYSTORE ==="
  keytool -genkeypair -v -keystore "$KEYSTORE" -alias calculator -keyalg RSA -keysize 4096 -validity 10000 -storepass "${KEYSTORE_PASSWORD:-changeit}" -keypass "${KEYSTORE_PASSWORD:-changeit}" -dname "CN=Calculator" >/dev/null
fi
if [ -f release-keystore-password.txt ]; then PASS_ARGS="--ks-pass file:release-keystore-password.txt --key-pass file:release-keystore-password.txt"; else PASS_ARGS="--ks-pass pass:${KEYSTORE_PASSWORD:-changeit} --key-pass pass:${KEYSTORE_PASSWORD:-changeit}"; fi
# Іконки генеруються, якщо їх немає (бінарні PNG у репозиторій не кладемо).
[ -f app/src/main/res/mipmap-xxxhdpi/ic_launcher.png ] || python3 tools/make_icons.py
# TDLib .so мають лежати в app/src/main/jniLibs/arm64-v8a/ (див. README, розділ збірки).
for so in libtdjni.so libcryptox.so libsslx.so; do [ -f "app/src/main/jniLibs/arm64-v8a/$so" ] || { echo "Missing app/src/main/jniLibs/arm64-v8a/$so — see README build section"; exit 1; }; done
$BT/apksigner sign --ks "$KEYSTORE" $PASS_ARGS --out "$OUT" build-manual/aligned.apk
echo "=== verify $OUT ==="
$BT/apksigner verify --verbose --print-certs "$OUT" | head -8
$BT/aapt dump badging "$OUT" | head -6
$BT/aapt dump permissions "$OUT"
unzip -l "$OUT" | grep -E '\.so|classes.*dex|resources.arsc'
python3 - "$OUT" <<'PY'
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1])
for i in z.infolist():
    if i.filename == 'resources.arsc':
        print('resources.arsc compress_type:', i.compress_type, '(0=STORED)')
PY
ls -lh "$OUT"
sha256sum "$OUT"
