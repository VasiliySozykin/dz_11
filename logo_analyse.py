import pandas as pd
import json
import matplotlib.pyplot as plt
import seaborn as sns
import numpy as np

raw_data = [
    {"EventCode": "4688", "New_Process_Name": "C:\\Program Files\\SplunkUniversalForwarder\\bin\\splunk-winprintmon.exe", "Message": "A new process has been created..."},
    {"EventCode": "4689", "Process_Name": "C:\\Program Files\\SplunkUniversalForwarder\\bin\\splunk-regmon.exe", "Message": "A process has exited..."},
    {"EventCode": "4624", "Account_Name": "we9028srv$", "Message": "An account was successfully logged on..."},
    {"EventCode": "4703", "Process_Name": "svchost.exe", "Message": "A user right was adjusted..."},
    {"EventCode": "4703", "Process_Name": "TiWorker.exe", "Message": "A user right was adjusted..."},
    {"EventCode": "4703", "Process_Name": "TiWorker.exe", "Message": "A user right was adjusted..."},
    {"EventCode": "4689", "Process_Name": "C:\\Program Files\\SplunkUniversalForwarder\\bin\\splunk-powershell.exe", "Message": "A process has exited..."},
    {"EventCode": "4688", "New_Process_Name": "C:\\Program Files\\SplunkUniversalForwarder\\bin\\splunk-MonitorNoHandle.exe", "Message": "A new process has been created..."}
]
df_win = pd.DataFrame(raw_data)
dns_data = {
    'domain': [
        'google.com', 'facebook.com', 'malicious-site.xyz', 'google.com', 
        'tunneling.badactor.cc', 'yandex.ru', 'a1b2c3d4e5.dga-domain.top', 
        'google.com', 'mining-pool.site', 'update-windows-kernel.com'
    ],
    'query_type': ['A', 'A', 'A', 'AAAA', 'TXT', 'A', 'A', 'A', 'CNAME', 'A']
}
df_dns = pd.DataFrame(dns_data)
df_win['EventCode'] = df_win['EventCode'].astype(str)

print("--- Данные загружены ---")
print(f"Windows Logs: {len(df_win)} записей")
print(f"DNS Logs: {len(df_dns)} записей")
print("-" * 30)
suspicious_events_summary = []
powershell_events = df_win[
    (df_win['New_Process_Name'].str.contains('powershell', case=False, na=False)) | 
    (df_win['Process_Name'].str.contains('powershell', case=False, na=False))
]
if not powershell_events.empty:
    count = len(powershell_events)
    suspicious_events_summary.append({'Event': 'PowerShell Execution', 'Count': count, 'Type': 'WinEventLog'})
privilege_changes = df_win[df_win['EventCode'] == '4703']
if not privilege_changes.empty:
    count = len(privilege_changes)
    suspicious_events_summary.append({'Event': 'Privilege Adjustment (4703)', 'Count': count, 'Type': 'WinEventLog'})
process_creation = df_win[df_win['EventCode'] == '4688']
suspicious_events_summary.append({'Event': 'Process Creation (4688)', 'Count': len(process_creation), 'Type': 'WinEventLog'})
long_domains = df_dns[df_dns['domain'].str.len() > 20]
if not long_domains.empty:
    count = len(long_domains)
    suspicious_events_summary.append({'Event': 'Long/Suspicious DNS Query', 'Count': count, 'Type': 'DNS'})

suspicious_tlds = ['.xyz', '.top', '.cc']
pattern = '|'.join([f"\\{tld}$" for tld in suspicious_tlds]) 
risky_tlds_df = df_dns[df_dns['domain'].str.contains(pattern, regex=True)]

if not risky_tlds_df.empty:
    count = len(risky_tlds_df)
    suspicious_events_summary.append({'Event': 'Query to Risky TLD', 'Count': count, 'Type': 'DNS'})

df_viz = pd.DataFrame(suspicious_events_summary)
df_viz = df_viz.sort_values(by='Count', ascending=False).head(10)
plt.figure(figsize=(12, 6))
sns.set_style("whitegrid")
barplot = sns.barplot(
    data=df_viz,
    x='Count',
    y='Event',
    hue='Type',  
    dodge=False,
    palette='viridis'
)
plt.title('Топ подозрительных событий безопасности (WinEventLog + DNS)', fontsize=16)
plt.xlabel('Количество событий', fontsize=12)
plt.ylabel('Тип события', fontsize=12)
plt.legend(title='Источник логов')
for container in barplot.containers:
    barplot.bar_label(container)
plt.tight_layout()
plt.show()