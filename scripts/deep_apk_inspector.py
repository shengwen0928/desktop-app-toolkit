"""Deep Android APK / DEX / Native SO Inspector & Privacy/SDK Auditor.

Fuses `SimoneAvogadro/android-reverse-engineering-skill` defensive auditing patterns:
  - Parses APK/XAPK ZIP structure, Dalvik DEX headers, and ELF `.so` JNI exports.
  - Detects analytics/tracker SDKs (Firebase, Adjust, AppsFlyer, Mixpanel, Amplitude, Segment, Braze).
  - Detects ad/consent SDKs (AdMob, AppLovin, IronSource, UnityAds, UMP/IAB-TCF).
  - Detects packer/framework signatures (Bangcle, Jiagu, Legu, Flutter, Hermes/RN).
  - Detects network stack patterns (OkHttp, Retrofit, Volley, gRPC).
"""
import argparse
import json
import re
import struct
import tempfile
import zipfile
from pathlib import Path

API_RE = re.compile(rb"https?://[A-Za-z0-9._:/?=&%-]{8,120}")
JNI_RE = re.compile(rb"Java_[A-Za-z0-9_]{5,120}")

TRACKER_SIGS: dict[str, bytes] = {
    "Firebase-Analytics": b"com/google/firebase/analytics",
    "AppsFlyer": b"com/appsflyer/",
    "Adjust": b"com/adjust/sdk/",
    "Mixpanel": b"com/mixpanel/android/",
    "Amplitude": b"com/amplitude/api/",
    "Segment": b"com/segment/analytics/",
    "Braze": b"com/braze/",
}

AD_CONSENT_SIGS: dict[str, bytes] = {
    "AdMob": b"com/google/android/gms/ads/",
    "AppLovin": b"com/applovin/",
    "IronSource": b"com/ironsource/",
    "UnityAds": b"com/unity3d/ads/",
    "UMP-Consent": b"com/google/android/ump/",
}

PROTECTION_SO_SIGS: dict[str, str] = {
    "libSecShell.so": "Bangcle",
    "libjiagu.so": "Qihoo360",
    "libshella.so": "Tencent-Legu",
    "libexec.so": "Ijiami",
    "libflutter.so": "Flutter-DartAOT",
    "libhermes.so": "ReactNative-Hermes",
}

NETWORK_SIGS: dict[str, bytes] = {
    "OkHttp": b"okhttp3/",
    "Retrofit": b"retrofit2/",
    "Volley": b"com/android/volley/",
    "gRPC": b"io/grpc/",
}


def inspect_elf_so(blob: bytes, name: str) -> dict:
    if blob[:4] != b"\x7fELF":
        return {"name": name, "valid_elf": False}
    ei_class = blob[4]  # 1=32bit, 2=64bit
    jni_exports = sorted({m.decode("ascii", errors="ignore") for m in JNI_RE.findall(blob)})
    apis = sorted({m.decode("ascii", errors="ignore") for m in API_RE.findall(blob)})
    return {
        "name": name,
        "valid_elf": True,
        "arch": "ELF64" if ei_class == 2 else "ELF32",
        "size_bytes": len(blob),
        "jni_symbol_count": len(jni_exports),
        "jni_symbols_sample": jni_exports[:25],
        "embedded_urls_sample": apis[:15],
    }


def inspect_apk(apk_path: Path) -> dict:
    with zipfile.ZipFile(apk_path, "r") as zf:
        names = zf.namelist()
        dex_files = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
        so_files = [n for n in names if n.startswith("lib/") and n.endswith(".so")]

        endpoints = set()
        trackers_found = set()
        ads_found = set()
        network_found = set()
        dex_info = []
        for dn in dex_files:
            blob = zf.read(dn)
            magic = blob[:8].decode("ascii", errors="replace").replace("\n", "\\n")
            str_ids_size = struct.unpack_from("<I", blob, 56)[0] if len(blob) >= 60 else 0
            dex_info.append({"name": dn, "magic": magic, "size_bytes": len(blob), "string_ids": str_ids_size})
            for u in API_RE.findall(blob):
                endpoints.add(u.decode("ascii", errors="ignore"))
            for sdk, sig in TRACKER_SIGS.items():
                if sig in blob:
                    trackers_found.add(sdk)
            for sdk, sig in AD_CONSENT_SIGS.items():
                if sig in blob:
                    ads_found.add(sdk)
            for net_k, sig in NETWORK_SIGS.items():
                if sig in blob:
                    network_found.add(net_k)

        protections = sorted({label for sn in so_files for so_name, label in PROTECTION_SO_SIGS.items() if sn in sn and sn.endswith(so_name)})
        so_reports = [inspect_elf_so(zf.read(sn), sn) for sn in so_files[:20]]
        return {
            "apk": str(apk_path),
            "total_entries": len(names),
            "has_manifest": "AndroidManifest.xml" in names,
            "dex_files": dex_info,
            "so_count": len(so_files),
            "native_libs": so_reports,
            "protections_and_runtimes": protections,
            "tracker_sdks": sorted(trackers_found),
            "ad_and_consent_sdks": sorted(ads_found),
            "network_clients": sorted(network_found),
            "api_endpoints_sample": sorted(endpoints)[:50],
        }


def repair_dex_header_bytes(dex_bytes: bytes) -> tuple[bytes, dict]:
    """Repair dumped Android DEX SHA-1 signature (12..32) and Adler32 checksum (8..12)
    (fused from `LING71671/open-reverselab` repair_dex_header)."""
    import hashlib
    import zlib
    data = bytearray(dex_bytes)
    if len(data) < 32 or not data.startswith(b"dex\n"):
        raise ValueError("Not a valid DEX header")
    sig = hashlib.sha1(data[32:]).digest()
    data[12:32] = sig
    csum = zlib.adler32(data[12:]) & 0xFFFFFFFF
    data[8:12] = csum.to_bytes(4, "little")
    return bytes(data), {"sha1": sig.hex(), "adler32_le": f"{csum:08x}"}


def run_self_test(work_dir: Path) -> dict:
    work_dir.mkdir(parents=True, exist_ok=True)
    apk_p = work_dir / "probe.apk"
    fake_dex = b"dex\n035\x00" + b"\x00" * 52 + b"com/google/firebase/analytics okhttp3/OkHttpClient https://api.example.com/v1/events com/google/android/ump/Consent"
    fake_elf = b"\x7fELF\x02" + b"\x00" * 20 + b"Java_com_example_NativeBridge_init"
    with zipfile.ZipFile(apk_p, "w") as zf:
        zf.writestr("AndroidManifest.xml", "<manifest package='com.example.probe'/>")
        zf.writestr("classes.dex", fake_dex)
        zf.writestr("lib/arm64-v8a/libflutter.so", fake_elf)
    rep = inspect_apk(apk_p)
    if "Firebase-Analytics" not in rep["tracker_sdks"] or "OkHttp" not in rep["network_clients"] or "Flutter-DartAOT" not in rep["protections_and_runtimes"]:
        raise AssertionError(f"APK self-test failed: {rep}")
    repaired_dex, dex_meta = repair_dex_header_bytes(fake_dex)
    if len(repaired_dex) != len(fake_dex) or len(dex_meta["sha1"]) != 40:
        raise AssertionError(f"DEX header repair failed: {dex_meta}")
    return {"self_test": "PASSED", "dex_header_repaired": dex_meta, **rep}


def main():
    p = argparse.ArgumentParser(description="Zero-JADX Android APK/DEX/SO Deep Inspector & Privacy Auditor")
    p.add_argument("--apk", help="Path to .apk or .xapk")
    p.add_argument("--self-test", action="store_true")
    args = p.parse_args()
    if args.self_test:
        with tempfile.TemporaryDirectory() as td:
            print(json.dumps(run_self_test(Path(td)), indent=2, ensure_ascii=False))
        return
    if not args.apk:
        p.error("--apk is required unless --self-test is passed")
    print(json.dumps(inspect_apk(Path(args.apk)), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
