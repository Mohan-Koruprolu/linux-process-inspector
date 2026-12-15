# Architecture

```text
CLI (python -m src.process_inspector)
             |
       ProcessInspector
        /              \
 Linux: /proc/PID/*       macOS: ps
        \              /
           ProcessInfo
                |
       DiagnosticSummary / JSON report
```

Linux exposes one directory per process under `/proc`. The status file contains
`Name`, `State`, `Pid`, `PPid`, `VmRSS`, and `VmSize`. A process can exit
between directory discovery and file reading, so listing treats that race as a
skipped record. State codes `Z` and `D` become diagnostic warnings. macOS does
not provide Linux procfs; it uses `ps` for the same metadata and resources.
