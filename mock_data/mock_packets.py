"""
High-fidelity mock packet data for demonstrating and testing the PacketProcessor.
These objects mimic the behavior of Scapy packets.
"""

from types import SimpleNamespace

# --- Mock Layer Definitions ---
# These simple objects represent the data within a Scapy layer.
MOCK_ARP_LAYER = SimpleNamespace(
    psrc="192.168.1.1",
    hwsrc="00:11:22:33:44:55",
)

MOCK_ETHER_LAYER_NORMAL = SimpleNamespace(
    src="aa:bb:cc:dd:ee:ff",
)

MOCK_IP_LAYER_NORMAL = SimpleNamespace(
    src="192.168.1.101",
)


# --- Mock Packet Class ---
class MockPacket:
    """
    A mock object that simulates a Scapy packet by implementing the
    .haslayer() and __getitem__ methods, making it compatible with
    the PacketProcessor's logic.
    """
    def __init__(self, layers: dict):
        self._layers = layers

    def haslayer(self, layer_name_or_class) -> bool:
        """Checks if the packet contains a layer by its string name."""
        # In real Scapy, this can be a class. We simplify to use string keys.
        if isinstance(layer_name_or_class, str):
            return layer_name_or_class in self._layers
        # Fallback for class-like objects if needed, though not used in our mocks
        return layer_name_or_class.__name__ in self._layers

    def __getitem__(self, layer_name_or_class):
        """Allows accessing a layer using dictionary-like syntax."""
        if isinstance(layer_name_or_class, str):
            return self._layers[layer_name_or_class]
        return self._layers[layer_name_or_class.__name__]


# --- Instantiated Mock Packets ---

# A mock ARP packet simulating a spoofing attack.
MOCK_ARP_SPOOF_PACKET = MockPacket(
    layers={
        "ARP": MOCK_ARP_LAYER
    }
)

# A mock normal packet for populating the device tracker.
MOCK_NORMAL_PACKET = MockPacket(
    layers={
        "Ether": MOCK_ETHER_LAYER_NORMAL,
        "IP": MOCK_IP_LAYER_NORMAL,
    }
)
