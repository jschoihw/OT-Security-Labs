# Modbus/TCP Unauthorized Command Injection

A minimal, isolated lab demonstrating how the lack of built-in authentication and encryption in **Modbus/TCP** allows an attacker on the same network to read and manipulate PLC states directly.

## Architecture

The lab consists of two virtual machines connected via an isolated VirtualBox **Internal Network** (`OT_Sandbox`) with no routing, firewall, or internet access:

```text
+---------------------------+                +---------------------------+
|       Attacker VM         |  Modbus/TCP    |        Target PLC         |
|      Kali Linux (CLI)     | -------------> |  Ubuntu Desktop + OpenPLC |
|     192.168.50.20/24      |   (Port 502)   |      192.168.50.10/24     |
+---------------------------+                +---------------------------+
                     [ VirtualBox Internal Network: OT_Sandbox ]
```

| Role | System / Software | IP Address | Function |
|---|---|---|---|
| **Target (PLC)** | Ubuntu Desktop (Linked Clone) + OpenPLC Runtime | `192.168.50.10/24` | Simulates an industrial PLC listening on TCP port `502` and hosts the local OpenPLC Web UI (`:8080`) |
| **Attacker** | Kali Linux CLI (`nmap`, `pymodbus`, `tcpdump`/`tshark`) | `192.168.50.20/24` | Discovers the service, captures traffic, reads registers, and injects write commands |
