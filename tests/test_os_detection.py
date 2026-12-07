"""Agent OS detection: Windows 11 (reported by Python as 10.0), Linux distro names, x64 wording."""

from shared.agent_config import device_info, os_description


def test_windows_11_detected_from_build_number():
    assert os_description("Windows", "10", "10.0.26300", "AMD64") == "Windows 11 (build 26300, x64)"
    assert os_description("Windows", "10", "10.0.22000", "AMD64") == "Windows 11 (build 22000, x64)"


def test_windows_10_stays_windows_10():
    assert os_description("Windows", "10", "10.0.19045", "AMD64") == "Windows 10 (build 19045, x64)"


def test_windows_arm_and_32bit():
    assert os_description("Windows", "10", "10.0.26100", "ARM64").endswith("ARM64)")
    assert os_description("Windows", "10", "10.0.19045", "x86").endswith("x86)")


def test_windows_server_not_called_windows_11():
    out = os_description("Windows", "2022Server", "10.0.20348", "AMD64", edition="ServerStandard")
    assert "Server" in out and "Windows 11" not in out


def test_linux_distro_from_os_release():
    rel = {"PRETTY_NAME": "Ubuntu 24.04.1 LTS", "NAME": "Ubuntu"}
    assert os_description("Linux", "6.8.0-45-generic", "", "x86_64", linux_release=rel) == \
        "Ubuntu 24.04.1 LTS (kernel 6.8.0, x64)"
    assert os_description("Linux", "6.1.0", "", "aarch64", linux_release={"NAME": "Debian GNU/Linux"}) == \
        "Debian GNU/Linux (kernel 6.1.0, ARM64)"


def test_macos():
    assert os_description("Darwin", "23.5.0", "", "arm64", mac_version="14.5") == "macOS 14.5 (ARM64)"


def test_device_info_never_says_amd64_and_never_fails(monkeypatch):
    info = device_info("1.0.0")
    assert info["os"] and "AMD64" not in info["os"] and len(info["os"]) <= 255
    import shared.agent_config as ac
    monkeypatch.setattr(ac, "os_description", lambda: 1 / 0)          # detection bug -> safe fallback
    assert device_info("1.0.0")["os"]
