import re
import csv


AUTH_LOG_FILE = 'auth.log'
OUTPUT_CSV_FILE = 'logins.css'

accepted_pattern = re.compile(
    r'^(?P<timestamp>\w{3} \d{1,2} \d{2}:\d{2}:\d{2}) .*sshd.*Accepted publickey for (?P<user>\w+) from (?P<ip>[\d.]+) port (?P<port>\d+)'
)
rejected_pattern = re.compile(
    r'^(?P<timestamp>\w{3} \d{1,2} \d{2}:\d{2}:\d{2}) .*sshd.*(Rejected|authentication failure|Failed publickey) for (?P<user>\w+) from (?P<ip>[\d.]+)'
)

def parse_log():
    results = []

    with open(AUTH_LOG_FILE, 'r') as f:
        for line in f:
            
            accepted_match = accepted_pattern.search(line)
            if accepted_match:
                data = accepted_match.groupdict()
                results.append({
                    'timestamp': data['timestamp'],
                    'username': data['user'],
                    'ip': data['ip'],
                    'port': data['port'],
                    'status': 'Accepted'
                })
                continue  

            
            rejected_match = rejected_pattern.search(line)
            if rejected_match:
                data = rejected_match.groupdict()
                results.append({
                    'timestamp': data['timestamp'],
                    'username': data['user'],
                    'ip': data['ip'],
                    'port': '',  
                    'status': 'Rejected'
                })

    return results

def write_to_csv(entries, output_file):
    with open(output_file, 'w', newline='') as csvfile:
        fieldnames = ['timestamp', 'username', 'ip', 'port', 'status']
        writer = csv.DictWriter(csvfile, fieldnames=fieldnames)
        writer.writeheader()
        for row in entries:
            writer.writerow(row)

if __name__ == '__main__':
    entries = parse_log()
    write_to_csv(entries, OUTPUT_CSV_FILE)
    print(f"Written {len(entries)} entries to {OUTPUT_CSV_FILE}")
