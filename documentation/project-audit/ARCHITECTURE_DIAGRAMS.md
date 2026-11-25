# Architecture & Workflow Diagrams

**Project**: PS-02: Automated Malware Analysis & Threat Intelligence Platform  
**Audit Timestamp**: November 2026  
**Auditor**: Senior Cybersecurity Architect & Code Auditor  

---

## 1. High-Level System Architecture

```mermaid
flowchart TD
    subgraph ClientLayer ["Client / Presentation Layer"]
        Browser["Investigator Web Browser\n(Desktop / Laptop)"]
        UI["React 19 + Tailwind CSS + Lucide\n(SOC Dark Theme SPA)"]
        Browser --> UI
    end

    subgraph APILayer ["API & Application Gateway"]
        Uvicorn["Uvicorn ASGI Server\n(Port 8000)"]
        FastAPI["FastAPI Web Framework"]
        Router["REST API Router\n(/api/*)"]
        StaticServe["SPA Static File Server\n(frontend/dist)"]
        UI <-->|HTTP / REST JSON| Uvicorn
        Uvicorn --> FastAPI
        FastAPI --> Router
        FastAPI --> StaticServe
    end

    subgraph ServiceLayer ["Quarantine & Orchestration Services"]
        Quarantine["Quarantine File Storage\n(data/quarantine_uploads/)"]
        Sanitizer["Path Sanitizer &\nSize Validator (100MB Cap)"]
        ServiceRunner["Analysis Orchestrator\n(backend/services.py)"]
        Router --> Sanitizer
        Sanitizer --> Quarantine
        Router --> ServiceRunner
        ServiceRunner --> Quarantine
    end

    subgraph EngineLayer ["Native Static Analysis Engine (In-Process)"]
        Orchestrator["Pipeline Orchestrator\n(analyzer/engine.py)"]
        Hasher["Streaming Hasher\n(SHA-256, SHA-1, MD5)"]
        MagicBytes["File Type Classifier\n(Magic Header Detection)"]
        EntropyCalc["Shannon Entropy Analyzer\n(High Entropy > 7.2)"]
        FormatParsers["Format-Specific Dissectors\n(PE / ELF / PDF / APK)"]
        StringsScanner["mmap Strings & IOC Extractor\n(ASCII / UTF-16LE)"]
        YaraEngine["YARA Rules Scanner\n(23 Compiled Signatures)"]
        SummarySynth["Evidence-Based Verdict\nSynthesizer"]

        ServiceRunner --> Orchestrator
        Orchestrator --> Hasher
        Orchestrator --> MagicBytes
        Orchestrator --> EntropyCalc
        Orchestrator --> FormatParsers
        Orchestrator --> StringsScanner
        Orchestrator --> YaraEngine
        Orchestrator --> SummarySynth
    end

    subgraph DataLayer ["Persistence & Forensic Vault"]
        SQLite[("SQLite 3 Database Vault\n(data/investigations.db)")]
        ReportsJSON["Complete Schema 1.0\nJSON Reports"]
        ServiceRunner -->|Persist Records| SQLite
        Router -->|Query & Filter| SQLite
        SQLite -.-> ReportsJSON
    end
```

---

## 2. Frontend-to-Backend REST API Communication

```mermaid
sequenceDiagram
    autonumber
    actor Analyst as Investigator / Analyst
    participant UI as React Frontend (SPA)
    participant API as FastAPI Backend
    participant Services as Security & Services Layer
    participant Engine as Static Analysis Engine
    participant DB as SQLite Database

    Analyst->>UI: Selects file & clicks "Analyse File"
    UI->>UI: Validates format & file size (< 100MB)
    UI->>API: POST /api/analyze (multipart/form-data)
    activate API
    API->>Services: save_uploaded_file(file, filename)
    Services->>Services: sanitize_filename() & write chunked to quarantine
    API->>Services: run_static_analysis(quarantine_path, original_name)
    activate Services
    Services->>Engine: analyze_file(path, config)
    activate Engine
    Note over Engine: Stage 1: Streaming Hashes<br/>Stage 2: Magic-Byte Type<br/>Stage 3: File Info & Entropy<br/>Stage 4: Format Parser (PE/ELF/PDF/APK)<br/>Stage 5: Strings & IOCs<br/>Stage 6: YARA Heuristic Matching
    Engine-->>Services: Returns Standardized Report Dict
    deactivate Engine
    Services->>DB: save_investigation(record)
    Services->>Services: Safely unlink temporary quarantine file
    Services-->>API: Returns Full Forensic Report
    deactivate Services
    API-->>UI: HTTP 200 OK (JSON Payload)
    deactivate API
    UI->>UI: Updates State & Displays Multi-Tab Forensic Report
    UI->>Analyst: Renders Hashes, YARA hits, Strings, and Evidence Summary
```

---

## 3. Malware Analysis Execution Pipeline

```mermaid
flowchart TD
    Start(["Input: Quarantined Sample Path"]) --> V["Step 1: Input Validation\n(Ensure regular file, check size <= 100MB)"]
    
    V -->|Valid| H["Step 2: Cryptographic Hashing\n(Stream 1MB chunks: SHA-256, SHA-1, MD5)"]
    V -->|Invalid| Err["Record Validation Error\nin result['errors']"]

    H --> T["Step 3: Magic-Byte Identification\n(Inspect head 4096 bytes: PE, ELF, PDF, APK, ZIP)"]
    T --> E["Step 4: Shannon Entropy & File Info\n(Measure byte randomness: High entropy > 7.2)"]

    E --> MP{"Step 5: Format Parser\nAvailable?"}
    MP -->|PE Executable| PE["pe_parser.py\n(Sections, Imports, Exports, Imphash, Authenticode)"]
    MP -->|Linux ELF| ELF["elf_parser.py\n(Segments, PT_GNU_STACK, Dynamic tags, Symbols)"]
    MP -->|PDF Document| PDF["pdf_parser.py\n(15 Keywords, /JS, /OpenAction, URIs, Trailing EOF)"]
    MP -->|Android APK| APK["apk_parser.py\n(Permissions, Binary XML, DEX Magic, Native ABIs)"]
    MP -->|Generic / Unknown| GEN["Generic Metadata Only\n(No format-specific parser)"]

    PE --> S["Step 6: Memory-Mapped String Extraction\n(Printable ASCII & UTF-16LE, min length = 4)"]
    ELF --> S
    PDF --> S
    APK --> S
    GEN --> S

    S --> IOC["Regex IOC Discovery\n(URLs, IPv4, Domains, Emails, Paths, RegKeys)"]
    IOC --> API["Suspicious API Classifier\n(Injection, Anti-Analysis, Persistence, Network)"]

    API --> Y["Step 7: YARA Rule Scanner\n(23 rules compiled independently: PE, ELF, PDF, APK, Generic)"]
    
    Y --> Sum["Step 8: Evidence-Based Verdict Synthesis\n(Compile confirmed observations vs suspicious indicators)"]
    Sum --> End(["Output: Standardized JSON Report"])
    Err --> End
```

---

## 4. Threat Intelligence Enrichment Pipeline (Current & Planned)

```mermaid
flowchart LR
    subgraph Implemented ["Milestone 1 (Operational)"]
        Sample["Sample Binary / Document"] --> ExtStrings["Printable Strings Scanner\n(mmap buffer)"]
        ExtStrings --> RegexFilter["Regex Pattern Matchers"]
        RegexFilter --> IOC1["Extracted URLs"]
        RegexFilter --> IOC2["IPv4 Addresses"]
        RegexFilter --> IOC3["FQDN Domains"]
        RegexFilter --> IOC4["Registry Run Keys"]
        RegexFilter --> IOC5["System File Paths"]
        ExtStrings --> APICat["API Classifier\n(Process Injection, Persistence)"]
    end

    subgraph PlannedM2 ["Milestone 2 (Dynamic Sandbox)"]
        Detonate["Isolated QEMU/KVM Detonation"]
        PCAP["Network PCAP Sniffer"]
        KernelTrace["Kernel API Hooking"]
        Detonate --> PCAP
        Detonate --> KernelTrace
        PCAP --> C2Extract["C2 Beaconing IP & Port"]
        KernelTrace --> Mutexes["Created Mutexes & Registry Keys"]
    end

    subgraph PlannedM3 ["Milestone 3 (Threat Intel Feeds)"]
        IOC1 & IOC2 & IOC3 & C2Extract --> STIX["STIX 2.1 Builder\n(Cyber Observable Objects)"]
        APICat & KernelTrace --> MITRE["MITRE ATT&CK\nTechnique Mapper"]
        STIX --> TAXII["TAXII 2.1 Server\n(Intel Sharing Feed)"]
        STIX --> ExtThreat["External Enrichment\n(VirusTotal, AlienVault OTX, AbuseIPDB)"]
    end
```

---

## 5. Database Schema Architecture

```mermaid
erDiagram
    INVESTIGATIONS {
        TEXT id PK "Unique UUID (Primary Key)"
        TEXT filename "Original uploaded sample filename"
        TEXT sha256 "SHA-256 cryptographic hash (Indexed)"
        TEXT sha1 "SHA-1 cryptographic hash"
        TEXT md5 "MD5 cryptographic hash"
        INTEGER file_size "File size in bytes"
        TEXT file_type "Detected format: pe, elf, pdf, apk, zip, unknown"
        TEXT verdict "Verdict: likely_malicious, suspicious, no_detections, informational"
        TEXT highest_severity "Severity: critical, high, medium, low, info, null"
        INTEGER yara_match_count "Total number of triggered YARA rules"
        INTEGER iocs_count "Total number of extracted network/system IOCs"
        TEXT status "Analysis status: success, partial, error"
        REAL duration_ms "Engine execution duration in milliseconds"
        TEXT created_at "ISO-8601 UTC timestamp (Indexed DESC)"
        TEXT report_json "Complete serialized JSON report (Schema 1.0)"
    }
```
