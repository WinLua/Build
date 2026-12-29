# WinLua Build roadmap

## 1. Validate workloads on the builder

- Complete the WinLua runtime bootstrap and CPU preflight on Ubuntu x64.
- Run a native Torch-N build with Lua 5.5.1. Check numerical parity with PyTorch on shared inputs and weights, then time comparable workloads with fixed thread counts on an idle builder.
- Build LLVM-MinGW and LibreSSL from pinned sources. Use the upstream LLVM-MinGW scripts and LibreSSL CMake build under XMake. Record dependency versions, durations, peak disk usage and Windows x64 and ARM64 smoke-test results.
- Retain test results, benchmark JSON, build logs, receipts and checksums. Keep SBOMs with the artifacts when available.

## 2. Automate verified commands and collect metrics

- Use Jenkins as the preferred self-hosted CI candidate. Version its configuration and have agents run the same XMake commands used in the manual runs. Publish JUnit reports and archive build and benchmark artifacts.
- Collect host metrics with Prometheus and visualize CPU, memory, disk and network usage in Grafana. Add build duration and queue time when the jobs expose those metrics.
- Schedule long source builds separately from quick checks. Give benchmark runs an idle agent and record its hardware profile.

## 3. Track experiments and GPU jobs

- Use MLflow to compare Torch-N and PyTorch runs by dataset, code revision, hyperparameters, throughput, accuracy and saved model artifacts.
- Collect GPU utilization and VRAM metrics in Prometheus and surface them in Grafana when disposable GPU workers are introduced.

Build owns the job definitions and report formats. Infra owns hosts, networking and service deployment. Complete and review the manual runs before installing the CI and reporting services.
