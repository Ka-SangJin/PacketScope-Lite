
import socket
import subprocess
import psutil


# Windows에서 기본 게이트웨이 조회
def get_default_gateway(interface_name):
    # PowerShell 명령어에 인터페이스 이름 전달
    safe_name = interface_name.replace("'", "''")

    command = (
        f"(Get-NetIPConfiguration -InterfaceAlias "
        f"'{safe_name}').IPv4DefaultGateway.NextHop"
    )

    try:
        result = subprocess.run(
            ["powershell", "-NoProfile", "-Command", command],
            capture_output=True,
            text=True,
            timeout=10
        )

        if result.returncode != 0:
            return None

        return result.stdout.strip() or None

    except (subprocess.SubprocessError, OSError):
        return None


# 네트워크 인터페이스 정보 수집
def get_network_interfaces():
    interfaces = []

    addresses = psutil.net_if_addrs()
    stats = psutil.net_if_stats()

    for name, address_list in addresses.items():
        status = stats.get(name)
        ipv4 = None

        for address in address_list:
            if address.family == socket.AF_INET:
                ipv4 = address.address
                break

        connected = status.isup if status else False

        gateway = (
            get_default_gateway(name)
            if connected else None
        )

        interfaces.append({
            "name": name,
            "connected": connected,
            "speed_mbps": status.speed if status else 0,
            "ipv4": ipv4,
            "gateway": gateway
        })

    return interfaces


if __name__ == "__main__":
    for interface in get_network_interfaces():
        print(interface)
