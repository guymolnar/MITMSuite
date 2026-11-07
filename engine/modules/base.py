from scapy.packet import Packet


class Module:
    def process(self, packet: Packet) -> Packet | None:
        return packet

    def start(self) -> None:
        pass

    def stop(self) -> None:
        pass
