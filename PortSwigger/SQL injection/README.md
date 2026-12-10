# PortSwigger Web Security Academy: SQL Injection Labs

Hands-on write-ups, PoC screenshots, and multi-threaded Python automation scripts for the **SQL Injection** learning path on [PortSwigger Web Security Academy](https://portswigger.net/web-security/sql-injection).

- **Progress:** `17 / 18` Labs Solved
- **Classification:** [CWE-89: SQL Injection](https://cwe.mitre.org/data/definitions/89.html) | **OWASP Top 10:** `A03:2021 – Injection`
- **Quick Reference:** [SQL Injection Cheatsheet](SQL_INJECTION_CHEATSHEET.md)

---

## Tooling & Methodology
- **Proxy & Intruder:** Built and tested using **[opentrap](https://opentrap.github.io/opentrap/)** and **Burp Suite Community Edition** (Repeater / Intruder) without relying on Burp Suite Professional.
- **Automation:** For brute-force blind labs (Boolean, Conditional Errors, and Time-based), standalone multi-threaded Python 3 scripts (`script/exploit.py`) using only the Python standard library are included alongside the write-ups.

---

## Lab Index

| # | Lab Title | Level | Technique | Status | Write-up | Script |
| :-: | :--- | :--- | :--- | :---: | :--- | :---: |
| 1 | SQL injection vulnerability in WHERE clause allowing retrieval of hidden data | Apprentice | In-band / `WHERE` Clause Bypass | Solved | [README](Lab_SQL_injection_vulnerability_in_WHERE_clause_allowing_retrieval_of_hidden_data/README.md) | - |
| 2 | SQL injection vulnerability allowing login bypass | Apprentice | Authentication Bypass | Solved | [README](Lab_SQL_injection_vulnerability_allowing_login_bypass/README.md) | - |
| 3 | SQL injection UNION attack, determining the number of columns returned by the query | Practitioner | In-band / UNION Attack | Solved | [README](Lab_SQL_injection_UNION_attack_determining_the_number_of_columns_returned_by_the_query/README.md) | - |
| 4 | SQL injection UNION attack, finding a column containing text | Practitioner | In-band / UNION Attack | Solved | [README](Lab_SQL_injection_UNION_attack_finding_a_column_containing_text/README.md) | - |
| 5 | SQL injection UNION attack, retrieving data from other tables | Practitioner | In-band / UNION Attack | Solved | [README](Lab_SQL_injection_UNION_attack_retrieving_data_from_other_tables/README.md) | - |
| 6 | SQL injection UNION attack, retrieving multiple values in a single column | Practitioner | In-band / UNION Attack | Solved | [README](Lab_SQL_injection_UNION_attack_retrieving_multiple_values_in_a_single_column/README.md) | - |
| 7 | SQL injection attack, querying the database type and version on Oracle | Practitioner | In-band / UNION Attack (Oracle) | Solved | [README](Lab_SQL_injection_attack_querying_the_database_type_and_version_on_Oracle/README.md) | - |
| 8 | SQL injection attack, querying the database type and version on MySQL and Microsoft | Practitioner | In-band / UNION Attack (MySQL/MSSQL) | Solved | [README](Lab_SQL_injection_attack_querying_the_database_type_and_version_on_MySQL_and_Microsoft/README.md) | - |
| 9 | SQL injection attack, listing the database contents on non-Oracle databases | Practitioner | In-band / Schema Enumeration | Solved | [README](Lab_SQL_injection_attack_listing_the_database_contents_on_non-Oracle_databases/README.md) | - |
| 10 | SQL injection attack, listing the database contents on Oracle | Practitioner | In-band / Schema Enumeration (Oracle) | Solved | [README](Lab_SQL_injection_attack_listing_the_database_contents_on_Oracle/README.md) | - |
| 11 | Visible error-based SQL injection | Practitioner | Visible Error-based (PostgreSQL) | Solved | [README](Lab_Visible_error-based_SQL_injection/README.md) | - |
| 12 | Blind SQL injection with conditional responses | Practitioner | Blind / Boolean-based | Solved | [README](Lab_Blind_SQL_injection_with_conditional_responses/README.md) | [exploit.py](Lab_Blind_SQL_injection_with_conditional_responses/script/exploit.py) |
| 13 | Blind SQL injection with conditional errors | Practitioner | Blind / Error-based (Oracle) | Solved | [README](Lab_Blind_SQL_injection_with_conditional_errors/README.md) | [exploit.py](Lab_Blind_SQL_injection_with_conditional_errors/script/exploit.py) |
| 14 | Blind SQL injection with time delays | Practitioner | Blind / Time-based (PostgreSQL) | Solved | [README](Lab_Blind_SQL_injection_with_time_delays/README.md) | - |
| 15 | Blind SQL injection with time delays and information retrieval | Practitioner | Blind / Time-based (PostgreSQL) | Solved | [README](Lab_Blind_SQL_injection_with_time_delays_and_information_retrieval/README.md) | [exploit.py](Lab_Blind_SQL_injection_with_time_delays_and_information_retrieval/script/exploit.py) |
| 16 | Blind SQL injection with out-of-band interaction | Practitioner | Blind / Out-of-Band (OAST / Oracle) | Solved | [README](Lab_Blind_SQL_injection_with_out-of-band_interaction/README.md) | - |
| 17 | Blind SQL injection with out-of-band data exfiltration | Practitioner | Blind / Out-of-Band Data Exfiltration | Skipped (Burp Pro Required) | [Lab Link](https://portswigger.net/web-security/sql-injection/blind/lab-out-of-band-data-exfiltration) | - |
| 18 | SQL injection with filter bypass via XML encoding | Practitioner | In-band / UNION + WAF Bypass | Solved | [README](Lab_SQL_injection_with_filter_bypass_via_XML_encoding/README.md) | - |

---

## Note on Lab #17 (Out-of-Band Data Exfiltration)
PortSwigger Academy's egress firewall blocks outbound traffic from lab containers to external OAST listeners (such as Interactsh or custom DNS servers) and only permits lookups to Burp Collaborator's default public server (`*.oastify.com` / `*.burpcollaborator.net`). Because solving **Blind SQL injection with out-of-band data exfiltration** requires reading the exfiltrated administrator password from the Collaborator DNS callback, it cannot be completed without a **Burp Suite Professional** license. The theoretical Oracle, MSSQL, PostgreSQL, and MySQL exfiltration payloads are still documented in [SQL_INJECTION_CHEATSHEET.md](SQL_INJECTION_CHEATSHEET.md).
