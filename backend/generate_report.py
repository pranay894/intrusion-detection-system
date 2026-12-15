import os
import docx
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT, WD_ALIGN_VERTICAL
from docx.oxml import parse_xml, OxmlElement
from docx.oxml.ns import nsdecls, qn

def create_report():
    doc = docx.Document()

    # Page Margins
    for section in doc.sections:
        section.top_margin = Inches(1.0)
        section.bottom_margin = Inches(1.0)
        section.left_margin = Inches(1.0)
        section.right_margin = Inches(1.0)

    # Style definitions
    styles = doc.styles

    # Normal Style
    normal_style = styles['Normal']
    normal_style.font.name = 'Calibri'
    normal_style.font.size = Pt(11)
    normal_style.font.color.rgb = RGBColor(51, 51, 51) # #333333

    # Color Palette Constants
    COLOR_PRIMARY = RGBColor(27, 54, 93)     # Deep Navy
    COLOR_SECONDARY = RGBColor(46, 91, 136)  # Slate Blue
    COLOR_ACCENT = RGBColor(194, 65, 12)     # Rust / Amber
    COLOR_MUTED = RGBColor(100, 116, 139)    # Slate 500
    HEX_HEADER_BG = "1B365D"
    HEX_PRIMARY = "1B365D"
    HEX_LIGHT_ROW = "F8FAFC"
    HEX_BORDER = "CBD5E1"
    HEX_CODE_BG = "F1F5F9"

    # Helper: Set cell shading
    def set_cell_shading(cell, color_hex):
        shading = parse_xml(f'<w:shd {nsdecls("w")} w:fill="{color_hex}"/>')
        cell._tc.get_or_add_tcPr().append(shading)

    # Helper: Set table borders
    def set_table_borders(table):
        tblPr = table._tbl.tblPr
        borders = parse_xml(
            f'<w:tblBorders {nsdecls("w")}>'
            f'<w:top w:val="single" w:sz="4" w:space="0" w:color="{HEX_BORDER}"/>'
            f'<w:bottom w:val="single" w:sz="6" w:space="0" w:color="{HEX_PRIMARY}"/>'
            f'<w:insideH w:val="single" w:sz="4" w:space="0" w:color="{HEX_BORDER}"/>'
            f'<w:insideV w:val="none"/>'
            f'<w:left w:val="none"/>'
            f'<w:right w:val="none"/>'
            f'</w:tblBorders>'
        )
        tblPr.append(borders)

    # Helper: Add Headings with formatting
    def add_h1(text):
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(18)
        p.paragraph_format.space_after = Pt(6)
        p.paragraph_format.keep_with_next = True
        run = p.add_run(text)
        run.font.name = 'Calibri'
        run.font.size = Pt(18)
        run.font.bold = True
        run.font.color.rgb = COLOR_PRIMARY
        return p

    def add_h2(text):
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(14)
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.keep_with_next = True
        run = p.add_run(text)
        run.font.name = 'Calibri'
        run.font.size = Pt(14)
        run.font.bold = True
        run.font.color.rgb = COLOR_SECONDARY
        return p

    def add_h3(text):
        p = doc.add_paragraph()
        p.paragraph_format.space_before = Pt(10)
        p.paragraph_format.space_after = Pt(2)
        p.paragraph_format.keep_with_next = True
        run = p.add_run(text)
        run.font.name = 'Calibri'
        run.font.size = Pt(12)
        run.font.bold = True
        run.font.color.rgb = RGBColor(71, 85, 105)
        return p

    def add_p(text):
        p = doc.add_paragraph()
        p.paragraph_format.space_after = Pt(6)
        p.paragraph_format.line_spacing = 1.15
        p.add_run(text)
        return p

    def add_bullet(text, bold_prefix=""):
        p = doc.add_paragraph(style='List Bullet')
        p.paragraph_format.space_after = Pt(3)
        p.paragraph_format.line_spacing = 1.15
        if bold_prefix:
            r_bold = p.add_run(bold_prefix)
            r_bold.font.bold = True
            r_bold.font.color.rgb = COLOR_PRIMARY
        p.add_run(text)
        return p

    def add_code_block(code_text):
        table = doc.add_table(rows=1, cols=1)
        table.alignment = WD_TABLE_ALIGNMENT.CENTER
        cell = table.cell(0, 0)
        set_cell_shading(cell, HEX_CODE_BG)
        cell.width = Inches(6.5)
        
        # Border
        tcPr = cell._tc.get_or_add_tcPr()
        borders = parse_xml(
            f'<w:tcBorders {nsdecls("w")}>'
            f'<w:top w:val="none"/>'
            f'<w:left w:val="single" w:sz="24" w:space="0" w:color="{HEX_HEADER_BG}"/>'
            f'<w:bottom w:val="none"/>'
            f'<w:right w:val="none"/>'
            f'</w:tcBorders>'
        )
        tcPr.append(borders)

        p = cell.paragraphs[0]
        p.paragraph_format.space_before = Pt(4)
        p.paragraph_format.space_after = Pt(4)
        p.paragraph_format.line_spacing = 1.05
        run = p.add_run(code_text)
        run.font.name = 'Consolas'
        run.font.size = Pt(9.5)
        run.font.color.rgb = RGBColor(30, 41, 59)
        doc.add_paragraph().paragraph_format.space_after = Pt(4)

    # -------------------------------------------------------------
    # COVER / HEADER TITLE
    # -------------------------------------------------------------
    title_p = doc.add_paragraph()
    title_p.paragraph_format.space_before = Pt(24)
    title_p.paragraph_format.space_after = Pt(4)
    title_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    title_run = title_p.add_run("SSH Sentinel: Real-Time SSH Brute-Force Detection, Active Deception, and Automated Native Firewall Response Using Splunk")
    title_run.font.name = 'Calibri'
    title_run.font.size = Pt(24)
    title_run.font.bold = True
    title_run.font.color.rgb = COLOR_PRIMARY

    sub_p = doc.add_paragraph()
    sub_p.paragraph_format.space_after = Pt(18)
    sub_p.alignment = WD_ALIGN_PARAGRAPH.CENTER
    sub_run = sub_p.add_run("Comprehensive Engineering Report, System Architecture, Novelties, and Implementation Guide")
    sub_run.font.name = 'Calibri'
    sub_run.font.size = Pt(13)
    sub_run.font.color.rgb = COLOR_MUTED

    # Meta Table
    meta_table = doc.add_table(rows=4, cols=2)
    meta_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    meta_data = [
        ("Project Title:", "SSH Sentinel (Real-Time Brute-Force Defense & Mitigation)"),
        ("Domain:", "Network Security, SIEM & SOAR, Active Cyber Deception, Endpoint Defense"),
        ("Architecture:", "Windows-Native OpenSSH + Splunk Enterprise + FastAPI + Defender Firewall"),
        ("Documentation Version:", "Version 2.0 (Production / Viva Final)")
    ]
    for row_idx, (k, v) in enumerate(meta_data):
        c0 = meta_table.cell(row_idx, 0)
        c1 = meta_table.cell(row_idx, 1)
        c0.width = Inches(2.0)
        c1.width = Inches(4.5)
        p0 = c0.paragraphs[0]
        r0 = p0.add_run(k)
        r0.font.bold = True
        r0.font.size = Pt(10)
        r0.font.color.rgb = COLOR_PRIMARY
        p1 = c1.paragraphs[0]
        r1 = p1.add_run(v)
        r1.font.size = Pt(10)
    set_table_borders(meta_table)

    doc.add_page_break()

    # -------------------------------------------------------------
    # SECTION 1: EXECUTIVE SUMMARY & ABSTRACT
    # -------------------------------------------------------------
    add_h1("1. Executive Summary & Project Abstract")
    add_p(
        "Modern enterprise computing infrastructure faces an unrelenting volume of automated Secure Shell (SSH) brute-force attacks. "
        "Adversaries utilize distributed botnets, dictionary spraying, and timing evasion techniques to systematically compromise administrative credentials. "
        "Traditional endpoint defense frameworks, such as standard Fail2ban on Linux, exhibit critical architectural limitations: they are bound to single-host Linux OS environments, "
        "rely on naive fixed-window threshold counting, lack centralized security analytics, and are vulnerable to sliding-window evasion and recidivist bot cycling."
    )
    add_p(
        "SSH Sentinel is a robust, end-to-end Security Information and Event Management (SIEM) and Security Orchestration, Automation, and Response (SOAR) platform. "
        "Originally relying on an external Ubuntu Virtual Machine (VM), this project was re-engineered and migrated into an elegant, high-performance Windows-native architecture. "
        "The system turns the host Windows laptop into an enterprise-grade SSH honeypot/server, ingests OpenSSH operational event logs in real time into Splunk Enterprise, "
        "analyzes telemetry via high-performance Search Processing Language (SPL) queries, and executes autonomous containment using native Windows Defender Firewall rules."
    )
    add_p(
        "Beyond standard thresholding, SSH Sentinel introduces two major security innovations: Active Cyber Deception through Canary Honey-Users (providing instant zero-tolerance quarantine on Attempt #1), "
        "and a Progressive Recidivism Strike Matrix (enforcing adaptive exponential quarantine: Strike 1 at 5 minutes, Strike 2 at 15 minutes, and Strike 3 at 60 minutes). "
        "The complete solution features automated log forwarding, a dynamic RESTful containment agent, safety guardrails preventing host/gateway lockout, and an industrial-grade SOC dashboard."
    )

    # -------------------------------------------------------------
    # SECTION 2: PROBLEM STATEMENT & MOTIVATION
    # -------------------------------------------------------------
    add_h1("2. Problem Statement & Motivation")
    add_h2("2.1 Limitations of Existing Academic and Industry Setups")
    add_bullet(
        "Traditional college demonstrations deploy SSH servers on virtualized Linux guest OSs (e.g., Ubuntu VM) and rely on local bash scripts with iptables. "
        "This introduces severe virtualization overhead, networking isolation issues (NAT/Bridged adapter confusion), and high barrier of deployment.",
        bold_prefix="Linux VM & Hypervisor Dependency: "
    )
    add_bullet(
        "Standard brute-force utilities evaluate events within a rigid sliding window (e.g., 5 failures in 5 minutes). Attackers who distribute attempts across multiple bots "
        "or target unused administrative accounts are allowed to proceed unimpeded until the numerical threshold is reached.",
        bold_prefix="Naive Numerical Counting: "
    )
    add_bullet(
        "When an attacker is blocked for a fixed duration (e.g., 5 minutes), the botnet simply pauses, resumes hammering the endpoint immediately upon rule expiry, "
        "and repeats indefinitely without escalating penalties.",
        bold_prefix="The 'Cool-Off' Exploit (Zero Recidivism Memory): "
    )
    add_bullet(
        "Without integration into an enterprise SIEM like Splunk, security operators lack centralized indexing, historic search, correlation across endpoints, "
        "and forensic visualization.",
        bold_prefix="Absence of Enterprise SIEM Telemetry: "
    )

    add_h2("2.2 Architectural Evolution: Ubuntu VM vs. SSH Sentinel Windows Native")
    
    comp_table = doc.add_table(rows=6, cols=3)
    comp_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(comp_table)
    
    headers = ["Evaluation Metric", "Legacy Ubuntu VM Setup", "New SSH Sentinel Windows Native"]
    for i, h in enumerate(headers):
        cell = comp_table.cell(0, i)
        set_cell_shading(cell, HEX_HEADER_BG)
        p = cell.paragraphs[0]
        r = p.add_run(h)
        r.font.bold = True
        r.font.color.rgb = RGBColor(255, 255, 255)
        r.font.size = Pt(10)

    rows_data = [
        ("Target SSH Server", "Ubuntu VM (sshd on Linux guest)", "Windows OpenSSH Server (sshd on Windows host)"),
        ("Containment Mechanism", "Linux iptables / ufw inside VM", "Windows Defender Firewall (Kernel-level TCP rule)"),
        ("Telemetry Pipeline", "Local syslog files via universal forwarder", "PowerShell Operational Event Log forwarder to Splunk TCP 5514"),
        ("Deception Capabilities", "None (Blind threshold waiting)", "Active Canary Honey-Users (Instant block on Attempt #1)"),
        ("Offender Memory", "Stateless (Fixed duration re-blocks)", "Progressive Recidivism Strike Matrix (5m -> 15m -> 60m)")
    ]
    for row_idx, rdata in enumerate(rows_data, start=1):
        for col_idx, text in enumerate(rdata):
            cell = comp_table.cell(row_idx, col_idx)
            if row_idx % 2 == 1:
                set_cell_shading(cell, HEX_LIGHT_ROW)
            p = cell.paragraphs[0]
            r = p.add_run(text)
            r.font.size = Pt(9.5)
            if col_idx == 0:
                r.font.bold = True

    # -------------------------------------------------------------
    # SECTION 3: SYSTEM ARCHITECTURE & DATA FLOW
    # -------------------------------------------------------------
    add_h1("3. System Architecture & End-to-End Workflow")
    add_p(
        "SSH Sentinel operates across seven distinct lifecycle stages, establishing a real-time reactive loop between attacker actions, log collection, "
        "statistical aggregation, policy evaluation, firewall enforcement, and SOC visual reporting."
    )
    
    add_h2("3.1 Telemetry and Containment Data Flow")
    flow_diagram = (
        "+-----------------------------------------------------------------------------+\n"
        "|                             ATTACK GENERATION                               |\n"
        "|  Android Phone 1 (Termux)    Android Phone 2 (JuiceSSH)   Android Phone 3  |\n"
        "+-----------------------------------------------------------------------------+\n"
        "                                      | Inbound SSH (TCP Port 22)\n"
        "                                      v\n"
        "+-----------------------------------------------------------------------------+\n"
        "|                     WINDOWS HOST SSH TARGET (0.0.0.0:22)                    |\n"
        "|  - Microsoft OpenSSH Server (`sshd.exe`)                                    |\n"
        "|  - Logs failed auth events to `Microsoft-Windows-OpenSSH/Operational`       |\n"
        "+-----------------------------------------------------------------------------+\n"
        "                                      |\n"
        "                                      v\n"
        "+-----------------------------------------------------------------------------+\n"
        "|                    LOG STREAMING PIPELINE (PowerShell)                      |\n"
        "|  - `forward_windows_ssh_logs.ps1` polls Event Log records                   |\n"
        "|  - Transforms to standard syslog: `Failed password for <user> from <ip>`    |\n"
        "|  - Streams continuously over TCP to `127.0.0.1:5514`                        |\n"
        "+-----------------------------------------------------------------------------+\n"
        "                                      |\n"
        "                                      v\n"
        "+-----------------------------------------------------------------------------+\n"
        "|                       SPLUNK ENTERPRISE SIEM ENGINE                         |\n"
        "|  - Raw TCP Receiver (Port 5514) -> Index: `ssh_live`                        |\n"
        "|  - Live field extraction: `username`, `src_ip`, `failed_attempts`           |\n"
        "|  - Aggregation: Per-IP statistics & Distributed username correlation        |\n"
        "+-----------------------------------------------------------------------------+\n"
        "                                      |\n"
        "                                      v\n"
        "+-----------------------------------------------------------------------------+\n"
        "|                  DETECTION & ORCHESTRATION ENGINE (FastAPI)                 |\n"
        "|  - Auto-detection worker queries Splunk via REST API (Port 8089)            |\n"
        "|  - Rule 1: Canary Deception -> If username in decoy list -> Instant HIGH!   |\n"
        "|  - Rule 2: Standard Brute-Force -> >=5 attempts (MEDIUM), >=10 (HIGH)       |\n"
        "|  - Rule 3: Distributed Botnet -> >=3 unique IPs, >=10 attempts (HIGH)       |\n"
        "+-----------------------------------------------------------------------------+\n"
        "                                      |\n"
        "                                      v\n"
        "+-----------------------------------------------------------------------------+\n"
        "|                   RESPONSE AGENT & DEFENDER FIREWALL (SOAR)                 |\n"
        "|  - Calculates Recidivism Strike Tier: Strike 1 (5m), Strike 2 (15m), S3 (60m)|\n"
        "|  - Evaluates Safety Guard: Verifies IP is not Loopback, Host, or Gateway    |\n"
        "|  - Executes `netsh advfirewall` inbound rule: `SSH Sentinel - Block <IP>`   |\n"
        "|  - Background Worker dynamically cleans up rule upon duration expiration    |\n"
        "+-----------------------------------------------------------------------------+\n"
        "                                      |\n"
        "                                      v\n"
        "+-----------------------------------------------------------------------------+\n"
        "|                           SOC DASHBOARD & AUDIT                             |\n"
        "|  - React 18 / Tailwind CSS enterprise interface                             |\n"
        "|  - Live KPI metrics, attack timeline, Canary alert pills, strike countdowns |\n"
        "+-----------------------------------------------------------------------------+"
    )
    add_code_block(flow_diagram)

    # -------------------------------------------------------------
    # SECTION 4: DETAILED COMPONENT ARCHITECTURE
    # -------------------------------------------------------------
    add_h1("4. Detailed Technical Components & Source Implementation")

    add_h2("4.1 Windows OpenSSH Server Setup")
    add_p(
        "Windows OpenSSH Server (`sshd`) is configured to listen across all network interfaces on TCP port 22 (`0.0.0.0:22` and `:::22`). "
        "Upon authentication failure, Windows OpenSSH logs structured event metadata to the channel `Microsoft-Windows-OpenSSH/Operational` with Event ID 4. "
        "To ensure robust network connectivity across college Wi-Fi, public hotspots, and local subnets, the firewall rule profile is set to `profile=any`, "
        "permanently resolving Windows' default habit of blocking inbound ports on networks categorized as 'Public'."
    )

    add_h2("4.2 Log Forwarding & Ingestion Pipeline")
    add_p(
        "Because Windows Event Logs cannot be consumed natively as standard Unix syslog without third-party agents, a lightweight PowerShell forwarder "
        "(`forward_windows_ssh_logs.ps1`) was developed. The script runs continuously in the background, extracts the payload, parses the authenticating user and source IP, "
        "and transmits RFC-compliant syslog strings directly to Splunk's live raw receiver:"
    )
    add_code_block(
        "Format: <38>TIMESTAMP HOSTNAME sshd[PID]: Failed password for [invalid user ]<USER> from <IP> port <PORT> ssh2\n"
        "Target: TCP 127.0.0.1:5514 | Index: ssh_live | Sourcetype: linux_secure"
    )

    add_h2("4.3 Splunk Enterprise Search Processing Language (SPL) Queries")
    add_p("The detection engine queries Splunk via the management REST API (`https://127.0.0.1:8089/services/search/jobs`). The SPL queries power both standard and distributed detection:")
    
    add_h3("Standard Brute-Force SPL (Per-IP Aggregation):")
    add_code_block(
        "search index=ssh_live sourcetype=linux_secure \"Failed password\"\n"
        "earliest=-5m latest=now\n"
        "| rex field=_raw \"Failed password for (?:invalid user )?(?<username>\\S+) from (?<src_ip>\\d+\\.\\d+\\.\\d+\\.\\d+)\"\n"
        "| where isnotnull(username) AND isnotnull(src_ip)\n"
        "| stats count as failed_attempts earliest(_time) as first_seen latest(_time) as last_seen by src_ip, username"
    )

    add_h3("Distributed Botnet SPL (Username Grouping Across Multiple IPs):")
    add_code_block(
        "search index=ssh_live sourcetype=linux_secure \"Failed password\"\n"
        "earliest=-5m latest=now\n"
        "| rex field=_raw \"Failed password for (?:invalid user )?(?<username>\\S+) from (?<src_ip>\\d+\\.\\d+\\.\\d+\\.\\d+)\"\n"
        "| where isnotnull(username) AND isnotnull(src_ip)\n"
        "| stats count as failed_attempts dc(src_ip) as unique_source_ips values(src_ip) as source_ips earliest(_time) as first_seen latest(_time) as last_seen by username"
    )

    add_h2("4.4 FastAPI Backend Engine (`app/`)")
    add_p(
        "The backend is built using FastAPI (Python 3.10) and implements an asynchronous lifespan manager. "
        "When `AUTO_DETECTION_ENABLED=true`, a background task runs every 10 seconds, invokes Splunk searches, evaluates policy thresholds, and triggers automated response actions without blocking incoming API queries. "
        "The database layer (`ssh_incidents.db`) manages schema migrations and transaction integrity for four tables: `incidents`, `distributed_incidents`, `response_actions`, and `block_approvals`."
    )

    add_h2("4.5 Autonomous Response Agent & Windows Defender Firewall (`agent/agent.py`)")
    add_p(
        "The response agent is an elevated microservice listening on `127.0.0.1:9000`. It enforces kernel-level inbound firewall containment rules using the Windows Netsh utility:"
    )
    add_code_block(
        "netsh advfirewall firewall add rule name=\"SSH Sentinel - Block <IP>\" dir=in action=block protocol=TCP localport=22 remoteip=<IP>"
    )
    add_p(
        "A background daemon thread (`expiration_worker`) executes every 2 seconds. When the rule's active lifespan expires, the worker dynamically issues:"
    )
    add_code_block(
        "netsh advfirewall firewall delete rule name=\"SSH Sentinel - Block <IP>\""
    )

    # -------------------------------------------------------------
    # SECTION 5: MAJOR NOVELTIES & INNOVATIONS
    # -------------------------------------------------------------
    add_h1("5. Key Innovations & Technical Novelties")
    add_p(
        "SSH Sentinel distinguishes itself from standard academic projects and commercial open-source tools (e.g. Fail2ban, DenyHosts) through four core technical innovations:"
    )

    add_h2("5.1 Novelty 1: Active Cyber Deception via Canary Honey-Users")
    add_bullet(
        "In enterprise environments, legitimate administrators log in using known, assigned account names. "
        "Accounts such as 'root', 'guest', 'support', 'pi', 'oracle', and 'ftp' never exist or should never receive direct login attempts on Windows.",
        bold_prefix="The Problem with Passive Waiting: "
    )
    add_bullet(
        "SSH Sentinel monitors an active decoy token list. If an attacker connects and attempts authentication against any canary username, "
        "the detection logic completely bypasses the standard 10-attempt threshold. It classifies the intent as unambiguously hostile and issues an "
        "INSTANT ZERO-TOLERANCE FIREWALL BLOCK on Attempt #1.",
        bold_prefix="Zero-Tolerance Decoy Routing: "
    )
    add_bullet(
        "Attackers executing automated credential dictionaries are neutralized before they can attempt common credentials against real accounts. "
        "The dashboard marks these events with an explicit [CANARY] tag for forensic auditing.",
        bold_prefix="Defensive Advantage: "
    )

    add_h2("5.2 Novelty 2: Progressive Recidivism & Adaptive Strike Escalation")
    add_bullet(
        "Standard brute-force blockers release the attacker after a fixed window (e.g., 5 minutes). Botnets exploit this 'cool-off period' by sleeping and resuming immediately.",
        bold_prefix="The 'Cool-Off' Vulnerability: "
    )
    add_bullet(
        "SSH Sentinel tracks an attacker IP's criminal history within SQLite. Each new offense escalates the strike tier:",
        bold_prefix="Multi-Tier Penalty Matrix: "
    )
    add_bullet("Standard 5-minute quarantine (First-time offender / typing error grace).", bold_prefix="• Strike 1: ")
    add_bullet("15-minute elevated containment (Repeat offender).", bold_prefix="• Strike 2: ")
    add_bullet("60-minute lockdown (Persistent hostile threat actor).", bold_prefix="• Strike 3+: ")
    add_bullet(
        "The response agent enforces these durations natively in Windows Firewall, and the SOC dashboard displays live countdown timers tailored to the exact strike level.",
        bold_prefix="SOC Visibility: "
    )

    add_h2("5.3 Novelty 3: Coordinated Distributed Botnet Correlation")
    add_bullet(
        "Modern botnets shard authentication tasks: Bot A makes 3 attempts, Bot B makes 3 attempts, and Bot C makes 3 attempts against the same username. "
        "Traditional single-IP detectors see only 3 attempts per IP and fail to trigger.",
        bold_prefix="Distributed Sharding Evasion: "
    )
    add_bullet(
        "SSH Sentinel executes dual-pass analytics in Splunk. The distributed search groups failures by targeted username, computes distinct source IPs via `dc(src_ip)`, "
        "and when >= 3 unique IPs generate >= 10 combined failures within 5 minutes, it flags a Distributed Attack.",
        bold_prefix="Cross-IP Statistical Correlation: "
    )
    add_bullet(
        "The Response Agent iterates over the entire botnet cluster, simultaneously blocking all participating attacker IPs in Windows Defender Firewall.",
        bold_prefix="Coordinated Multi-IP Containment: "
    )

    add_h2("5.4 Novelty 4: Dynamic Self-Defense & Host Safety Guardrails")
    add_bullet(
        "Automated response systems carry a catastrophic risk: self-lockout or dropping network infrastructure. "
        "SSH Sentinel implements a rigorous multi-tier IP validator prior to any firewall execution.",
        bold_prefix="Safety Engineering: "
    )
    add_bullet("Loopback addresses (`127.0.0.1`, `::1`) are permanently safeguarded.", bold_prefix="• Loopback Immunity: ")
    add_bullet("Local host IPs are dynamically discovered via `socket.gethostname()` and can never be blocked.", bold_prefix="• Host Interface Protection: ")
    add_bullet("Default gateway IPs (`netsh interface ipv4 show config`) are auto-discovered to avoid network partition.", bold_prefix="• Gateway Protection: ")
    add_bullet("When an Android phone acts as the mobile hotspot, its IP is the gateway. An environment flag (`ALLOW_GATEWAY_BLOCK=true`) safely allows inbound port 22 blocking for the phone while leaving outbound internet completely intact.", bold_prefix="• Mobile Hotspot Agility: ")

    # -------------------------------------------------------------
    # SECTION 6: ENTERPRISE SOC DASHBOARD
    # -------------------------------------------------------------
    add_h1("6. SOC Dashboard & Visual Management")
    add_p(
        "The user interface was built to mirror an industrial Security Operations Center (SOC) console, avoiding flashy, AI-generated neon tropes in favor of clean, "
        "high-density enterprise monitoring."
    )
    add_bullet("Aggregates Total Incidents, High Severity Counts, Recorded Attempts, New, Resolved, and Investigating alerts.", bold_prefix="Live KPI Metrics: ")
    add_bullet("Visualizes failure volume over time, highlighting attack bursts and distributed botnet spikes.", bold_prefix="Attack Timeline: ")
    add_bullet("Displays targeted usernames, distinguishing between legitimate accounts and Canary honeypot targets.", bold_prefix="Top Targets Panel: ")
    add_bullet("Interactive grid with severity badges (Critical, High, Medium, Low), attack types (Standard vs. Distributed), and Canary decoy indicators.", bold_prefix="Incident Management Table: ")
    add_bullet("Tracks active Windows Firewall rules, remaining block time with real-time countdown, and Strike Level progression.", bold_prefix="Response Audit History: ")

    # -------------------------------------------------------------
    # SECTION 7: STEP-BY-STEP DEMONSTRATION & VIVA GUIDE
    # -------------------------------------------------------------
    add_h1("7. Step-by-Step Demonstration & Verification Guide")
    add_p(
        "Follow this exact procedure during project evaluations or live demonstrations to prove the complete end-to-end functionality:"
    )

    add_h2("7.1 Starting the Project")
    add_p("Open an elevated Command Prompt or run `start_all.bat` as Administrator. This single launcher initiates all four subsystems:")
    add_bullet("Response Agent listening on `127.0.0.1:9000` (Elevated with firewall permissions).", bold_prefix="Window 1: ")
    add_bullet("FastAPI Backend listening on `127.0.0.1:8001`.", bold_prefix="Window 2: ")
    add_bullet("Windows OpenSSH Log Forwarder streaming to Splunk on TCP 5514.", bold_prefix="Window 3: ")
    add_bullet("Vite Development Server hosting the SOC Dashboard on `http://localhost:5173`.", bold_prefix="Window 4: ")

    add_h2("7.2 Demonstration Test Cases")
    
    test_table = doc.add_table(rows=5, cols=4)
    test_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(test_table)

    t_headers = ["Scenario", "Attacker Action (Termux)", "Expected Detection", "Enforced Defense"]
    for i, h in enumerate(t_headers):
        cell = test_table.cell(0, i)
        set_cell_shading(cell, HEX_HEADER_BG)
        p = cell.paragraphs[0]
        r = p.add_run(h)
        r.font.bold = True
        r.font.color.rgb = RGBColor(255, 255, 255)
        r.font.size = Pt(9.5)

    scenarios = [
        ("1. Normal Typo Grace", "ssh testuser@<IP> (1-4 failed attempts)", "Threshold not reached. No alert.", "No action taken. User can retry."),
        ("2. Standard Brute-Force", "ssh testuser@<IP> (10 failed attempts)", "HIGH severity Standard Incident created in Splunk.", "Windows Firewall block rule created. Phone hangs on port 22 for 5 minutes (Strike 1)."),
        ("3. Active Canary Deception", "ssh root@<IP> (1 single attempt)", "Instant HIGH severity Canary alert on Attempt #1.", "Zero-tolerance containment! Attacker blocked immediately without waiting for threshold."),
        ("4. Distributed Botnet", "3 phones each make 4 attempts against `testuser`", "Distributed Incident created (>=3 IPs, >=10 attempts).", "Simultaneous containment: Windows Firewall creates block rules for all 3 phones at once!")
    ]
    for row_idx, sdata in enumerate(scenarios, start=1):
        for col_idx, text in enumerate(sdata):
            cell = test_table.cell(row_idx, col_idx)
            if row_idx % 2 == 1:
                set_cell_shading(cell, HEX_LIGHT_ROW)
            p = cell.paragraphs[0]
            r = p.add_run(text)
            r.font.size = Pt(9)
            if col_idx == 0:
                r.font.bold = True

    add_h2("7.3 Verifying Firewall Enforcement in Windows")
    add_p("To show the evaluator that containment is truly enforced at the Windows kernel level, open PowerShell and run:")
    add_code_block("netsh advfirewall firewall show rule name=\"all\" | findstr \"SSH Sentinel - Block\"")
    add_p("To inspect a specific attacker's active block rule in detail:")
    add_code_block("netsh advfirewall firewall show rule name=\"SSH Sentinel - Block <ATTACKER_IP>\"")

    # -------------------------------------------------------------
    # SECTION 8: TECHNICAL ENVIRONMENT SPECIFICATIONS
    # -------------------------------------------------------------
    add_h1("8. Technical Specifications & Environment Matrix")
    
    env_table = doc.add_table(rows=9, cols=2)
    env_table.alignment = WD_TABLE_ALIGNMENT.CENTER
    set_table_borders(env_table)

    env_data = [
        ("Host Operating System", "Windows 11 Home / Pro (x64)"),
        ("SSH Server Engine", "Microsoft OpenSSH Server (sshd.exe) v9.x, Service 'sshd' (Automatic)"),
        ("SIEM Platform", "Splunk Enterprise v9.x, TCP Receiver 5514, Management Port 8089"),
        ("Backend Framework", "Python 3.10, FastAPI, Uvicorn, SQLite3, Httpx"),
        ("Frontend Technology", "React 18, Vite 5, Tailwind CSS, Lucide Icons"),
        ("Firewall Mechanism", "Windows Defender Firewall (`netsh advfirewall firewall`), Protocol TCP Port 22"),
        ("Attacker Devices", "Android Mobile Devices running Termux / OpenSSH Client"),
        ("Network Topology", "Local Wi-Fi Subnet / Mobile Hotspot Tethering (IPv4 Class A / C)")
    ]
    for row_idx, (k, v) in enumerate(env_data):
        c0 = env_table.cell(row_idx, 0)
        c1 = env_table.cell(row_idx, 1)
        c0.width = Inches(2.2)
        c1.width = Inches(4.3)
        if row_idx % 2 == 1:
            set_cell_shading(c0, HEX_LIGHT_ROW)
            set_cell_shading(c1, HEX_LIGHT_ROW)
        p0 = c0.paragraphs[0]
        r0 = p0.add_run(k)
        r0.font.bold = True
        r0.font.size = Pt(9.5)
        p1 = c1.paragraphs[0]
        r1 = p1.add_run(v)
        r1.font.size = Pt(9.5)

    # -------------------------------------------------------------
    # SECTION 9: CONCLUSION & FUTURE ENHANCEMENTS
    # -------------------------------------------------------------
    add_h1("9. Conclusion & Future Scope")
    add_p(
        "SSH Sentinel successfully demonstrates the modernization of endpoint intrusion detection and autonomous response. "
        "By replacing legacy VM hypervisors with native Windows services, integrating enterprise Splunk analytics, deploying Active Canary Deception, "
        "and instituting progressive strike penalties, the project achieves commercial-grade defense capabilities while remaining lightweight, transparent, and resilient."
    )
    add_h2("9.1 Future Roadmap")
    add_bullet("JA4 / HASSH SSH Fingerprinting in Splunk to identify attack toolchains (e.g. Paramiko vs. OpenSSH client) regardless of IP hopping.", bold_prefix="Client Handshake Fingerprinting: ")
    add_bullet("BGP Flowspec / Cloud Firewall API integration for upstream router-level blackholing during massive DDoS volumes.", bold_prefix="Upstream Threat Telemetry: ")
    add_bullet("Endless SSH banner streaming (SSH Tarpit) to starve attacker botnet connection thread pools.", bold_prefix="Active Tarpitting: ")

    # Save destination
    output_path = r"C:\Users\Pranay\Downloads\SSH_Sentinel_Complete_Project_Report.docx"
    doc.save(output_path)
    print(f"SUCCESS: Report saved to {output_path}")

if __name__ == "__main__":
    create_report()
