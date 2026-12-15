# Architecture

```text
CLI (python -m src.process_inspector)
             |
       ProcessInspector
        /              \
 Linux: /proc/PID/status   macOS: ps
        \              /
           ProcessInfo
```

Linux exposes one directory per process under `/proc`. The status file contains
`Name`, `State`, `Pid`, and `PPid`. A process can exit between directory
discovery and file reading, so listing treats that race as a skipped record.
macOS does not provide Linux procfs; it uses `ps` for the same basic fields.
