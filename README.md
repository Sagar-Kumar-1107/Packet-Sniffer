# Packet Sniffer

A lightweight command-line packet sniffer written in **C++** using **libpcap**. It captures live network traffic, parses packet information, and displays it in the terminal or exports it as JSON for further analysis.

> **Note:** This project has been developed and tested on **Ubuntu Linux**. Windows support has not been implemented or tested.

---

## Features

- Capture live network traffic using **libpcap**
- Select the network interface through command-line arguments
- Display parsed packet information in the terminal
- Export captured packets in JSON format
- Configurable default settings
- Lightweight and easy to use
- Simple command-line interface

---

## Requirements

- Ubuntu Linux (tested)
- C++17 compatible compiler (`g++`)
- `make`
- `libpcap`
- `nlohmann-json3-dev`

### Install Dependencies

```bash
sudo apt update
sudo apt install build-essential libpcap-dev
sudo apt install nlohmann-json3-dev
```

---

## Building

Clone the repository:

```bash
git clone https://github.com/Sagar-Kumar-1107/Packet-Sniffer.git
cd Packet-Sniffer
```

Compile the project:

```bash
make
```

This will generate the executable:

```text
sniffer
```

---

## Running

Packet capture requires root privileges.

Run with the default configuration:

```bash
sudo ./sniffer
```

## Command-Line Options

| Option | Argument | Description | Default |
|--------|----------|-------------|---------|
| `--if` | `<interface>` | Capture packets from the specified network interface. | Uses the default (eth0) interface if not specified. |
| `--bpf` | `"<filter>"` | Apply a Berkeley Packet Filter (BPF) expression to capture only matching packets. | No filter |
| `--num` | `<count>` | Stop capturing after the specified number of packets. Use `-1` for unlimited capture. | `-1` |
| `--list_if` | None | List all available network interfaces and exit. | Disabled |
| `--save` | None | Save captured packets to a JSON file named `output.json`. | Disabled |
| `--savew` | `<filename>` | Save captured packets to the specified JSON file. | `output.json` |

---

## Examples

### Capture on the default interface

```bash
sudo ./sniffer
```

### Capture on a specific interface

```bash
sudo ./sniffer --if eth0
```

### Capture only TCP packets

```bash
sudo ./sniffer --bpf "tcp"
```

### Capture only HTTP traffic

```bash
sudo ./sniffer --bpf "tcp port 80"
```

### Capture only DNS packets

```bash
sudo ./sniffer --bpf "udp port 53"
```

### Capture only packets from a host

```bash
sudo ./sniffer --bpf "host 192.168.1.10"
```

### Capture only 100 packets

```bash
sudo ./sniffer --num 100
```

### Save output to the default JSON file

```bash
sudo ./sniffer --save
```

### Save output to a custom JSON file

```bash
sudo ./sniffer --savew packets.json
```

### List available network interfaces

```bash
./sniffer --list_if
```

### Combine multiple options

```bash
sudo ./sniffer \
    --if wlan0 \
    --bpf "tcp and port 443" \
    --num 500 \
    --savew capture.json
``` 


---

## Output

### Terminal Output

Captured packets are displayed in the console with information such as:

- device
- Packet length
- Header Type
- Destination MAC
- Source MAC
- Ether Type
- Source IP
- Destination IP
- Protocol
- Payload Data

Example:

```text
[any] 
Captured packet length 106
SLL Header
Destination Mac address : ------
Source Mac address : ------
Ether Type : 8064
IP Header
Destination IP Address : 127.0.0.1
Source IP Address : 127.0.0.1
Protocol : 6
Payload Data
ASCII : .$....V.........
Hexadecimal : 82 24 01 00 04 b3 56 00 03 e4 b8 00 00 00 05 05
```

---

### JSON Output

The sniffer can also write captured packet information in JSON format.

Example:

```json
{"captured_packet_length":74,"ethernet":{"destination_mac":"00:XX:5d:XX:14:XX","ether_type":2048,"source_mac":"00:15:5d:XX:XX:XX"},"interface":"eth0","ip":{"destination_ip":"192.178.158.101","protocol":6,"source_ip":"172.31.153.0"},"link_layer":"Ethernet Header","payload":{"ascii":"GET / HTTP/1.1..Host: google.com..User-Agent: curl/8.5.0..Accept: */*....","hex":"47 45 54 20 2f 20 48 54 54 50 2f 31 2e 31 0d 0a 48 6f 73 74 3a 20 67 6f 6f 67 6c 65 2e 63 6f 6d 0d 0a 55 73 65 72 2d 41 67 65 6e 74 3a 20 63 75 72 6c 2f 38 2e 35 2e 30 0d 0a 41 63 63 65 70 74 3a 20 2a 2f 2a 0d 0a 0d 0a"}}

```
<img src="json_format_image.jpeg" alt="json output demo" width="600">

---

## How It Works

1. Initializes a `libpcap` capture session.
2. Opens the selected network interface.
3. Captures packets in real time.
4. Parses packet headers.
5. Displays packet information in the terminal or writes it to JSON.

---

## Limitations

- Tested only on **Ubuntu Linux**.
- Root (`sudo`) privileges are required for packet capture.
- Windows support has not been implemented.
- Output only first 16 Bytes of payload data.
---

## Future Improvements

- Support for Windows using Npcap
- PCAP file export
- IPv6 improvements
- Performance optimizations
- Colorized terminal output

---


## Author

**Sagar Kumar**

B.Tech, Mathematics and Computing  
Indian Institute of Technology Hyderabad