
rlv - Rancher Logs Viewer
=========================
A k9s-style terminal UI for browsing and analysing the output of the Rancher
logs-collector (rancher2_logs_collector.sh) completely offline.

python3 rlv.py <bundle-dir | bundle.tar.gz | dir-with-many-tarballs>
    python3 rlv.py <bundle> --summary
    python3 rlv.py <bundle> --issues
    python3 rlv.py <bundle> -c "get pods -A | grep -i crash" -c "grep -i x509"

Inside the TUI press:  to run a command,?  for help. Press Esc to go back to the previous screen. 

#Pure Python 3.8+ standard library (curses: Linux/macOS).

## 🔍 Real-World Troubleshooting Walkthrough

Point `r3v` (alias `rlv`) directly at a Rancher support bundle tarball to inspect cluster state offline:

```bash
alias r3v="python3 /path/to/rlv.py"
r3v /tmp/test-pool1-9glpm-kjmpg-2026-12-07_07_02_09.tar.gz
```



1. Instant Triage (**:get pods -A**)
Opens directly into a cluster-wide pod view so you can immediately spot ImagePullBackOff errors or restart spikes without manual extraction.

<img width="2966" height="1440" alt="get-pods-default-masked" src="https://github.com/user-attachments/assets/597a6ff7-5677-468f-b759-ac10e11b9115" />




2. Cluster-Wide Workload Inspection (:**get deployment**)
Press : and run get deployment to inspect replica readiness, container images, and selectors across every namespace in the bundle.



<img width="1999" height="249" alt="get_all_deployments" src="https://github.com/user-attachments/assets/99986a79-081e-4caa-b61c-3e46be6f113e" />


3. Namespace Isolation (**:get deployment -n cattle-system**)
Filter deployments down to a specific namespace like cattle-system to verify core Rancher components (cattle-cluster-agent, rancher-webhook, system-upgrade-controller).



<img width="1987" height="150" alt="get_deployment_ns" src="https://github.com/user-attachments/assets/80720f0e-8692-48c1-ae4c-dcb694dfd76f" />


4. Node Container Runtime Visibility (:**crictl-psa**)
Drill into node-level crictl outputs captured in the bundle to check container states, exited processes, attempt counts, and pod IDs.



<img width="1377" height="718" alt="crictlps" src="https://github.com/user-attachments/assets/f7e160b9-b720-4c8f-869a-9db6dadf1652" />
