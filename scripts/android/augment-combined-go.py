"""Exact, offline A1-only overlays on the combined engine staging tree."""
from pathlib import Path
import os
import subprocess

ROOT = Path(__file__).resolve().parents[2]
STAGE = ROOT / "out/android/combined-go"
GO = Path(os.environ.get("DEVOUR_ANDROID_COMBINED_GO_EXECUTABLE") or
          ROOT / "out/toolchains/go1.26.12-windows-amd64/go/bin/go.exe")
GOFMT = GO.with_name("gofmt.exe")

def exact_replace(path, old, new):
    text = path.read_text(encoding="utf-8")
    if old not in text and new in text:
        return
    if text.count(old) != 1:
        raise RuntimeError("A1 overlay context mismatch: " + str(path))
    path.write_text(text.replace(old, new), encoding="utf-8")

for name, module in [("wireguard-go", "golang.zx2c4.com/wireguard"),
                     ("amneziawg-go", "github.com/amnezia-vpn/amneziawg-go/v3")]:
    folder = STAGE / "sources" / name / "device"
    exact_replace(folder / "devour_binary_config.go",
        "\tif normalized.persistentKeepalive > 0 {\n\t\tpeer.SendKeepalive()\n\t}\n\tpeer.SendStagedPackets()",
        "\t// Bootstrap one authenticated handshake even when periodic keepalive is zero.\n"
        "\t// This executes only after Android has protected and bound both UDP sockets.\n"
        "\t// The signed periodic keepalive value remains unchanged.\n"
        "\tpeer.SendKeepalive()\n\tpeer.SendStagedPackets()")
    test = folder / "devour_binary_config_test.go"
    text = test.read_text(encoding="utf-8")
    # The old fixtures' ChannelBind only accepts ChannelEndpoint; production uses
    # StdNetEndpoint, so capture the real outgoing initial handshake in memory.
    text = text.replace('\n\t"' + module + '/conn/bindtest"', "")
    text = text.replace("binds := bindtest.NewChannelBinds()", "transport := newDevourA1CaptureBind()")
    text = text.replace("binds[0]", "transport")
    test.write_text(text, encoding="utf-8")
    template = (ROOT / "scripts/android/device_test.go.template").read_text(encoding="utf-8")
    (folder / "devour_a1_test.go").write_text(template.replace("@MODULE@", module), encoding="utf-8")

    tun = STAGE / "sources" / name / "tun/tun_linux.go"
    exact_replace(tun,
        "func CreateUnmonitoredTUNFromFD(fd int) (Device, string, error) {\n"
        "\terr := unix.SetNonblock(fd, true)\n"
        "\tif err != nil {\n\t\treturn nil, \"\", err\n\t}\n"
        "\tfile := os.NewFile(uintptr(fd), \"/dev/tun\")\n",
        "func CreateUnmonitoredTUNFromFD(fd int) (Device, string, error) {\n"
        "\t// Ownership is consumed on every path. Close through os.File so its\n"
        "\t// finalizer is cancelled before this descriptor can be recycled.\n"
        "\tfile := os.NewFile(uintptr(fd), \"/dev/tun\")\n"
        "\tif file == nil {\n\t\treturn nil, \"\", os.ErrInvalid\n\t}\n"
        "\ttransferred := false\n"
        "\tdefer func() {\n\t\tif !transferred {\n\t\t\t_ = file.Close()\n\t\t}\n\t}()\n"
        "\terr := unix.SetNonblock(fd, true)\n"
        "\tif err != nil {\n\t\treturn nil, \"\", err\n\t}\n")
    exact_replace(tun,
        "\treturn tun, name, err\n}",
        "\ttransferred = true\n\treturn tun, name, nil\n}")

for package in ["wgapi", "awgapi"]:
    path = STAGE / package / "api-android.go"
    exact_replace(path,
        "\tif err != nil {\n\t\t_ = unix.Close(fd)\n\t\treturn -1\n\t}",
        "\tif err != nil {\n\t\t// CreateUnmonitoredTUNFromFD has consumed and closed fd.\n\t\treturn -1\n\t}")
    data = path.read_text(encoding="utf-8")
    if "unix." in data:
        raise RuntimeError("Unexpected adapter unix ownership operation")
    data = data.replace('\n\t"golang.org/x/sys/unix"\n', "\n")
    path.write_text(data, encoding="utf-8")

paths = []
for folder in [STAGE / "wgapi", STAGE / "awgapi", STAGE / "singapi",
               STAGE / "sources/wireguard-go/device", STAGE / "sources/amneziawg-go/device",
               STAGE / "sources/wireguard-go/tun", STAGE / "sources/amneziawg-go/tun"]:
    paths.extend(str(p) for p in folder.glob("*.go") if p.name.startswith("devour") or folder.name.endswith("api") or p.name == "tun_linux.go")
subprocess.run([str(GOFMT), "-w", *paths], check=True)

# Execute the exact Linux factory body on Windows using an in-memory descriptor
# owner. This is a branch/ownership test, not a real Android ioctl/device test.
for name in ["wireguard-go", "amneziawg-go"]:
    path = STAGE / "sources" / name / "tun/tun_linux.go"
    source = path.read_text(encoding="utf-8")
    start = source.index("func CreateUnmonitoredTUNFromFD(")
    end = source.index("\n}", start) + 2
    body = source[start:end]
    harness = STAGE / "_fdtests" / name
    harness.mkdir(parents=True, exist_ok=True)
    test = (ROOT / "scripts/android/fd_test.go.template").read_text(encoding="utf-8")
    (harness / "factory_test.go").write_text(test.replace("@FACTORY@", body), encoding="utf-8")
    subprocess.run([str(GOFMT), "-w", str(harness / "factory_test.go")], check=True)
print("A1 exact handshake and consume-on-all-paths FD overlays applied; gofmt verified")
