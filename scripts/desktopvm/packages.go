// Debian bookworm 12.15, authenticated Release and main/binary-amd64/Packages.xz.
package main

var packages = map[string]struct{ SHA256, Filename string }{
	"busybox-static":    {"3d3fdbe91d4660c873e14b092c213fe81c1da6362daa236eb25d0171eb108744", "pool/main/b/busybox/busybox-static_1.35.0-4+deb12u1+b1_amd64.deb"},
	"fontconfig-config": {"281c66e46b95f045a0282a6c7a03b33de0e9a08d016897a759aaf4a04adfddbe", "pool/main/f/fontconfig/fontconfig-config_2.14.1-4_amd64.deb"},
	"fonts-dejavu-core": {"8892669e51aab4dc56682c8e39d8ddb7d70fad83c369344e1e240bf3ca22bb76", "pool/main/f/fonts-dejavu/fonts-dejavu-core_2.37-6_all.deb"},
	"fonts-wqy-zenhei":  {"cfed2c29164ff2f133e40ed2046610b172b8618d174840936ac4ec9b6fd668e7", "pool/main/f/fonts-wqy-zenhei/fonts-wqy-zenhei_0.9.45-8_all.deb"},
	"gcc-12-base":       {"1896a2aacf4ad681ff5eacc24a5b0ca4d5d9c9b9c9e4b6de5197bc1e116ea619", "pool/main/g/gcc-12/gcc-12-base_12.2.0-14+deb12u1_amd64.deb"},
	"libaudit-common":   {"17d0341ca6ce604ce59c296780ac2c2a24141a769823c50669af942c025e6591", "pool/main/a/audit/libaudit-common_3.0.9-1_all.deb"},
	"libaudit1":         {"30954df4b5a7c505661ba8ae5e6ea94f5805e408899fb400783bb166eb5ff306", "pool/main/a/audit/libaudit1_3.0.9-1_amd64.deb"},
	"libbrotli1":        {"563b4caec1aa5e876bd3355b36e7a38e1484baf5a293b48d1e8bd22db786e4d7", "pool/main/b/brotli/libbrotli1_1.0.9-2+b6_amd64.deb"},
	"libbsd0":           {"bb31cc8b40f962a85b2cec970f7f79cc704a1ae4bad24257a822055404b2c60b", "pool/main/libb/libbsd/libbsd0_0.11.7-2_amd64.deb"},
	"libbz2-1.0":        {"54149da3f44b22d523b26b692033b84503d822cc5122fed606ea69cc83ca5aeb", "pool/main/b/bzip2/libbz2-1.0_1.0.8-5+b1_amd64.deb"},
	"libc6":             {"ba4f88f73dbc3ae9055f3c20f4523bfdbaf1ad13ff95e258924f77d20b4fbedf", "pool/main/g/glibc/libc6_2.36-9+deb12u14_amd64.deb"},
	"libcap-ng0":        {"b4b54769c77e4a71c8b33aee4d600ba28a9994a1c6f60d55d4ebe7fc44882e07", "pool/main/libc/libcap-ng/libcap-ng0_0.8.3-1+b3_amd64.deb"},
	"libcap2":           {"8d684c673e7483802a5c447834b0df6fce006eb3a7109e1be412f5ad425bb24f", "pool/main/libc/libcap2/libcap2_2.66-4+deb12u3+b1_amd64.deb"},
	"libdbus-1-3":       {"18ee0ce5fab9f7b671e87da1e9fa18660e36e04a3402f24bdb8635e0ba1d35f6", "pool/main/d/dbus/libdbus-1-3_1.14.10-1~deb12u1_amd64.deb"},
	"libdrm-common":     {"32f9664138b38b224383c6986457d5ad2ec8efd559b1a0ce7749405f7a451aad", "pool/main/libd/libdrm/libdrm-common_2.4.114-1_all.deb"},
	"libdrm-intel1":     {"b0e39318d14c07f4d85668b6da7f66a1341addf87a47d785c34d5a8b393f544c", "pool/main/libd/libdrm/libdrm-intel1_2.4.114-1+b1_amd64.deb"},
	"libdrm2":           {"be18fb670797ba32da9628cf3e8acd83160d8db8c8dd842501dd8e401c3b5371", "pool/main/libd/libdrm/libdrm2_2.4.114-1+b1_amd64.deb"},
	"libelf1":           {"619add379c606b3ac6c1a175853b918e6939598a83d8ebadf3bdfd50d10b3c8c", "pool/main/e/elfutils/libelf1_0.188-2.1_amd64.deb"},
	"libexpat1":         {"2255e62fc22a86d2c544b8a3f516da9aee19383ad5742722ab4ce7f66a30dbc8", "pool/main/e/expat/libexpat1_2.5.0-1+deb12u2_amd64.deb"},
	"libffi8":           {"6d9f6c25c30efccce6d4bceaa48ea86c329a3432abb360a141f76ac223a4c34a", "pool/main/libf/libffi/libffi8_3.4.4-1_amd64.deb"},
	"libfontconfig1":    {"16ee38d374e064f534116dc442b086ef26f9831f1c0af7e5fb4fe4512e700649", "pool/main/f/fontconfig/libfontconfig1_2.14.1-4_amd64.deb"},
	"libfontenc1":       {"1d0aa6ea16a34a8de1ea170360c4cb699f3239aeddb292df2d2c4eb6e835de4b", "pool/main/libf/libfontenc/libfontenc1_1.1.4-1_amd64.deb"},
	"libfreetype6":      {"8043e479f73f29992d652e3f9dfe8b17f9780c7ea6330afe379ec5f9f188ac44", "pool/main/f/freetype/libfreetype6_2.12.1+dfsg-5+deb12u4_amd64.deb"},
	"libgcc-s1":         {"3016e62cb4b7cd8038822870601f5ed131befe942774d0f745622cc77d8a88f7", "pool/main/g/gcc-12/libgcc-s1_12.2.0-14+deb12u1_amd64.deb"},
	"libgcrypt20":       {"e7a56552139c693904a6f9712234c05fe918353273a7cbdb5e62f423ad71bb97", "pool/main/libg/libgcrypt20/libgcrypt20_1.10.1-3+deb12u1_amd64.deb"},
	"libgl1":            {"6f89b1702c48e9a2437bb3c1ffac8e1ab2d828fc28b3d14b2eecd4cc19b2c790", "pool/main/libg/libglvnd/libgl1_1.6.0-1_amd64.deb"},
	"libglapi-mesa":     {"2db5b13a6b7f4042f9a417ad7fa4338b6c47528dc64d7f89cfd5e53d07d76bc4", "pool/main/m/mesa/libglapi-mesa_22.3.6-1+deb12u2_amd64.deb"},
	"libglvnd0":         {"b6da5b153dd62d8b5e5fbe25242db1fc05c068707c365db49abda8c2427c75f8", "pool/main/libg/libglvnd/libglvnd0_1.6.0-1_amd64.deb"},
	"libglx0":           {"95f568df73dedf43ae66834a75502112e0d4f3ad7124f3dbfa790b739383b896", "pool/main/libg/libglvnd/libglx0_1.6.0-1_amd64.deb"},
	"libgpg-error0":     {"89944ee11d7370ce6ef46fc52f094c4a6512eff8943ec4c6ebefeae6360ceada", "pool/main/libg/libgpg-error/libgpg-error0_1.46-1_amd64.deb"},
	"libice6":           {"452796e565c9d42386bd59990000ae9c37d85e142e00ee2b14df0787e2bbf970", "pool/main/libi/libice/libice6_1.0.10-1_amd64.deb"},
	"liblz4-1":          {"64cde86cef1deaf828bd60297839b59710b5cd8dc50efd4f12643caaee9389d3", "pool/main/l/lz4/liblz4-1_1.9.4-1_amd64.deb"},
	"liblzma5":          {"f96d8876b53ec89d76a992bc199679b818cf518225a768954d9451fb556a4eb7", "pool/main/x/xz-utils/liblzma5_5.4.1-1+deb12u1_amd64.deb"},
	"libmd0":            {"03539fd30c509e27101d13a56e52eda9062bdf1aefe337c07ab56def25a13eab", "pool/main/libm/libmd/libmd0_1.0.4-2_amd64.deb"},
	"libpciaccess0":     {"4025f3608cf431c163efb94fdc553e7b93e16b8f0d741ea87762e19025ffc80e", "pool/main/libp/libpciaccess/libpciaccess0_0.17-2_amd64.deb"},
	"libpcre2-8-0":      {"030db54f4d76cdfe2bf0e8eb5f9efea0233ab3c7aa942d672c7b63b52dbaf935", "pool/main/p/pcre2/libpcre2-8-0_10.42-1_amd64.deb"},
	"libpixman-1-0":     {"9ed75ef81b6b1eba9e1357f8b0ce01d31112b0e07b2b685bee2cf627a8932892", "pool/main/p/pixman/libpixman-1-0_0.42.2-1_amd64.deb"},
	"libpng16-16":       {"a56d64bfaa9da12aafb83347909e62e6fd5fd251e6b34c194065911a30359978", "pool/main/libp/libpng1.6/libpng16-16_1.6.39-2+deb12u5_amd64.deb"},
	"libselinux1":       {"2b07f5287b9105f40158b56e4d70cc1652dac56a408f3507b4ab3d061eed425f", "pool/main/libs/libselinux/libselinux1_3.4-1+b6_amd64.deb"},
	"libsensors-config": {"7f3c9fbd822858a9e30335e4a7f66c9468962eb26cd375b93bc8b789660bf02f", "pool/main/l/lm-sensors/libsensors-config_3.6.0-7.1_all.deb"},
	"libsensors5":       {"b7eb91dce728fbb9203aec8b22637303b29821c3384e5f78a8ff348b4e44efe3", "pool/main/l/lm-sensors/libsensors5_3.6.0-7.1_amd64.deb"},
	"libsm6":            {"22a420890489023346f30fecef14ea900a0788e7bf959ef826aabb83944fccfb", "pool/main/libs/libsm/libsm6_1.2.3-1_amd64.deb"},
	"libstdc++6":        {"5cd3171216d4ab0fc911cfe9c35509bf2dd8f47761c43b7f6a4296701551a24d", "pool/main/g/gcc-12/libstdc++6_12.2.0-14+deb12u1_amd64.deb"},
	"libsystemd0":       {"013c07514a9e4933b2d5c098018695a6aa42d085dbc483ce2c094a954c8a1b0a", "pool/main/s/systemd/libsystemd0_252.39-1~deb12u2_amd64.deb"},
	"libtcl8.6":         {"976c4235b816635e1756016f3adbabb634e8b97a9f6b97cf901be099e4fd2487", "pool/main/t/tcl8.6/libtcl8.6_8.6.13+dfsg-2_amd64.deb"},
	"libtinfo6":         {"072d908f38f51090ca28ca5afa3b46b2957dc61fe35094c0b851426859a49a51", "pool/main/n/ncurses/libtinfo6_6.4-4_amd64.deb"},
	"libtk8.6":          {"b1c4042e5357d37170f210a106f3910c3eac21ae3ad9304d685d1f42dfd18d2e", "pool/main/t/tk8.6/libtk8.6_8.6.13-2_amd64.deb"},
	"libunwind8":        {"7b297868682836e4c87be349f17e4a56bc287586e3576503e84a5cb5485ce925", "pool/main/libu/libunwind/libunwind8_1.6.2-3_amd64.deb"},
	"libuuid1":          {"5fff398321da62d28a842bcbabd193d72ae21724962c029dc32b1dc6b2deaeaf", "pool/main/u/util-linux/libuuid1_2.38.1-5+deb12u3_amd64.deb"},
	"libx11-6":          {"d88c973e79fd9b65838d77624142952757e47a6eb1a58602acf0911cf35989f4", "pool/main/libx/libx11/libx11-6_1.8.4-2+deb12u2_amd64.deb"},
	"libx11-data":       {"987a848aeb1c358e4186368871b0526f10bb14c6b53214ab3bf8b69abb830191", "pool/main/libx/libx11/libx11-data_1.8.4-2+deb12u2_all.deb"},
	"libx11-xcb1":       {"f5da45e1d881a793250a96613f28c471a248877f1a0f18a5c90e2a620a76c898", "pool/main/libx/libx11/libx11-xcb1_1.8.4-2+deb12u2_amd64.deb"},
	"libxau6":           {"679db1c4579ec7c61079adeaae8528adeb2e4bf5465baa6c56233b995d714750", "pool/main/libx/libxau/libxau6_1.0.9-1_amd64.deb"},
	"libxaw7":           {"b208ae00c4ce66f0ef59a23ddaf9f9a84127c412e9f10a3817e34a095be6b72a", "pool/main/libx/libxaw/libxaw7_1.0.14-1_amd64.deb"},
	"libxcb-dri2-0":     {"ef4959aa9e09a0d38d1de432e747585129d5d2dc1d84c8b6b3d2ffc3708b5805", "pool/main/libx/libxcb/libxcb-dri2-0_1.15-1_amd64.deb"},
	"libxcb-dri3-0":     {"02699b144b9467de8636d27a76984b8f4e7b66e2d25d96df2b9677be86ee9a29", "pool/main/libx/libxcb/libxcb-dri3-0_1.15-1_amd64.deb"},
	"libxcb-glx0":       {"1bce55fc292d93fa5f7fa50f84cef99ec29be70d0ffe98e86b8008e59f4a34fa", "pool/main/libx/libxcb/libxcb-glx0_1.15-1_amd64.deb"},
	"libxcb-present0":   {"89383e627a4d17b9390d609b2459481bfd2029566367b43068586769e418b6e5", "pool/main/libx/libxcb/libxcb-present0_1.15-1_amd64.deb"},
	"libxcb-randr0":     {"f86e3d8ff8622871008833e9d064919b7a6237399c903c59fc330ff00f199ff5", "pool/main/libx/libxcb/libxcb-randr0_1.15-1_amd64.deb"},
	"libxcb-shm0":       {"c1afcef29dc78b95c475159b181b28b1dedaf1d5aa06efd2fa6d90c73bfbe0e5", "pool/main/libx/libxcb/libxcb-shm0_1.15-1_amd64.deb"},
	"libxcb-sync1":      {"3366ce715220d38dd0148b78a8e738137bade25ef7eec0698850c6f66800844f", "pool/main/libx/libxcb/libxcb-sync1_1.15-1_amd64.deb"},
	"libxcb-xfixes0":    {"d744a7ebad2cbcf301c96cd6a1ab3ee856e436fc7be5cff5b7c28ac2ac181a64", "pool/main/libx/libxcb/libxcb-xfixes0_1.15-1_amd64.deb"},
	"libxcb1":           {"fdc61332a3892168f3cc9cfa1fe9cf11a91dc3e0acacbc47cbc50ebaa234cc71", "pool/main/libx/libxcb/libxcb1_1.15-1_amd64.deb"},
	"libxdmcp6":         {"ecb8536f5fb34543b55bb9dc5f5b14c9dbb4150a7bddb3f2287b7cab6e9d25ef", "pool/main/libx/libxdmcp/libxdmcp6_1.1.2-3_amd64.deb"},
	"libxext6":          {"504b7be9d7df4f6f4519e8dd4d6f9d03a9fb911a78530fa23a692fba3058cba6", "pool/main/libx/libxext/libxext6_1.3.4-1+b1_amd64.deb"},
	"libxfixes3":        {"1cd616396ff2ecae77e6e8b5b7695d414f0146de2d147837a2a02165f99e1a2c", "pool/main/libx/libxfixes/libxfixes3_6.0.0-2_amd64.deb"},
	"libxfont2":         {"79b19a4170c015607096613e726a07dc5e55a516bf79adc770a883d4aec20d87", "pool/main/libx/libxfont/libxfont2_2.0.6-1_amd64.deb"},
	"libxft2":           {"cedaedf108a8c18e9d9ae8d773801db7c7f9a70b50ecd7723c607d549dacccee", "pool/main/x/xft/libxft2_2.3.6-1_amd64.deb"},
	"libxkbfile1":       {"7c58d9986f918b71568ad83dbb6f4ab22c185f243461d41acee920cc5e13d347", "pool/main/libx/libxkbfile/libxkbfile1_1.1.0-1_amd64.deb"},
	"libxmu6":           {"821e1cdd50bb64cf7429802f709f5d063c71ba745f12b4c7fcbcf022403fb0b0", "pool/main/libx/libxmu/libxmu6_1.1.3-3_amd64.deb"},
	"libxpm4":           {"505400598dcda712380f2e4a73b09b015a3fedf78bd874f6429622c448e249f9", "pool/main/libx/libxpm/libxpm4_3.5.12-1.1+deb12u1_amd64.deb"},
	"libxrandr2":        {"e2e10b672085ddf1d294cd689ed21bde5899325fd13626c2614b7d7b2d49a808", "pool/main/libx/libxrandr/libxrandr2_1.5.2-2+b1_amd64.deb"},
	"libxrender1":       {"b2a6d160578f359220101947c8d67059b44704a251e688de1d0b744fefedfd1a", "pool/main/libx/libxrender/libxrender1_0.9.10-1.1_amd64.deb"},
	"libxshmfence1":     {"1a38142e40e3d32dc4f9a326bf5617363b7d9b4bb762fdcdd262f2192092024d", "pool/main/libx/libxshmfence/libxshmfence1_1.3-1_amd64.deb"},
	"libxss1":           {"85cce16368f08a878fa892fbc54520fc654d00769cde6d300b8b802734a993c0", "pool/main/libx/libxss/libxss1_1.2.3-1_amd64.deb"},
	"libxt6":            {"f736fe003286af34935460662f52d32267703d6a1931580ca01641aedf00e8dd", "pool/main/libx/libxt/libxt6_1.2.1-1.1_amd64.deb"},
	"libxxf86vm1":       {"6f4ca916aaec26d7000fa7f58de3f71119309ab7590ce1f517abfe1825a676c7", "pool/main/libx/libxxf86vm/libxxf86vm1_1.1.4-1+b2_amd64.deb"},
	"libzstd1":          {"6315b5ac38b724a710fb96bf1042019398cb656718b1522279a5185ed39318fa", "pool/main/libz/libzstd/libzstd1_1.5.4+dfsg2-5_amd64.deb"},
	"tcl8.6":            {"4d539bdd459ea9fd5be25bf46c3c928ae5eb9cfdb5a1bf7ca25cacc596327d9d", "pool/main/t/tcl8.6/tcl8.6_8.6.13+dfsg-2_amd64.deb"},
	"tk8.6":             {"b083ff9f90271906a8347465a85c401c750a831fa72a5105ff599f029986447b", "pool/main/t/tk8.6/tk8.6_8.6.13-2_amd64.deb"},
	"tzdata":            {"0edb49f4dffe0d5608069f7e4ba4d69544d3b9e86fc314dd8b75e9958d8e5e98", "pool/main/t/tzdata/tzdata_2026b-0+deb12u1_all.deb"},
	"x11-xkb-utils":     {"b25970e444fadf4717e5624bc2a2eecef785d09d731b571da8d43f5297b43b12", "pool/main/x/x11-xkb-utils/x11-xkb-utils_7.7+7_amd64.deb"},
	"xgb":               {"d9f1948ad2a00e7b90739932a21aae456dd48ecdbca6300ed71e02764d4dcb4a", "pool/main/g/golang-github-burntsushi-xgb/golang-github-burntsushi-xgb-dev_0.0~git20210121.deaf085-1_all.deb"},
	"xkb-data":          {"28a79c61b785f403da93af58c39aed13c022032935e3e54362c6707169cfe982", "pool/main/x/xkeyboard-config/xkb-data_2.35.1-1_all.deb"},
	"xserver-common":    {"e233f6e7da5bca45d3bd9757009b3327614fd9098d80bef55aed7c9db2327342", "pool/main/x/xorg-server/xserver-common_21.1.7-3+deb12u12_all.deb"},
	"xvfb":              {"7f98f5ddc39593249330fa2612949b6298618b945becb2d9d7b598e7ca789ea0", "pool/main/x/xorg-server/xvfb_21.1.7-3+deb12u12_amd64.deb"},
	"zlib1g":            {"d7dd1d1411fedf27f5e27650a6eff20ef294077b568f4c8c5e51466dc7c08ce4", "pool/main/z/zlib/zlib1g_1.2.13.dfsg-1_amd64.deb"},
}

const initScript = `#!/bin/sh
export PATH=/bin:/usr/bin:/sbin:/usr/sbin
export HOME=/root TMPDIR=/tmp LANG=C.UTF-8 LC_ALL=C.UTF-8 DISPLAY=:92 NORAIN_TEST_WISH=/usr/bin/wish8.6
bb=/bin/busybox
$bb mount -t proc proc /proc
$bb mount -t sysfs sysfs /sys
$bb mount -t tmpfs tmpfs /dev/shm
$bb ip link set lo up
echo "CHECK Linux isolation"
$bb uname -srm
$bb ip addr
$bb ls -l /usr/bin/wish8.6
run() {
 Xvfb "$DISPLAY" -screen 0 1440x900x24 -nolisten tcp -noreset -extension GLX &
 pid=$!
 n=0
 while [ ! -S /tmp/.X11-unix/X92 ]; do
  n=$((n+1))
  if [ $n -gt 40 ]; then return 3;fi
  $bb sleep 0.1
 done
 /usr/bin/wish8.6 /probe.tcl || return 4
 /desktop.test -test.run '^TestDesktop(TkControls|Loopback|Headless|Ownership|Frames|Accounting)$' -test.timeout=90s -test.v -test.count=1 || return 5
 /norain-server lab init --home /tmp/lab --yes --json >/dev/null || return 6
 /norain-desktop --version --json || return 7
 /norain-desktop --home /tmp/lab/C1 &
 desktop=$!
 /capture || return 8
 wait "$desktop" || return 9
 test ! -e /tmp/lab/C1/runtime.json || return 10
 echo CHECK standalone exited=0
 kill "$pid"
 wait "$pid"
 return 0
}
if run; then echo DESKTOP_VM_PASS;else echo DESKTOP_VM_FAIL code=$?;fi
$bb poweroff -f
`
const probeScript = `package require Tk
label .probe -text "临时窗口验证"
pack .probe
update
if {![winfo ismapped .]} {exit 1}
puts "CHECK Tk=[package provide Tk] X11=[winfo server .] mapped=[winfo ismapped .] display=[winfo screenwidth .]x[winfo screenheight .] font=[font actual TkDefaultFont -family] Chinese=[expr {[lsearch -glob [font families] *WenQuan*] >= 0}]"
destroy .
exit 0`
