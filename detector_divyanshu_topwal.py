# detector_divyanshu_topwal.py

import sys
import csv
import json
import re

PHONE_REGEX = re.compile(r'\d{10}')
AADHAR_REGEX = re.compile(r'\b\d{4}\s?\d{4}\s?\d{4}\b')
PASSPORT_REGEX = re.compile(r'\b[A-Z]\d{7}\b')
UPI_REGEX = re.compile(r'[\w.-]+@\w+')
EMAIL_REGEX = re.compile(r'\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b')
NAME_REGEX = re.compile(r'\b[A-Z][a-z]+(?:\s[A-Z][a-z]+)+\b')

def redact_phone(phone_str):
    return f"{phone_str[:2]}XXXXXX{phone_str[-2:]}"

def redact_aadhar(aadhar_str):
    clean_aadhar = aadhar_str.replace(' ', '')
    return f"XXXXXXXX{clean_aadhar[-4:]}"

def redact_passport(passport_str):
    return f"{passport_str[0]}XXXXX{passport_str[-2:]}"

def redact_upi(upi_str):
    user, domain = upi_str.split('@', 1)
    return f"{'x' * len(user)}@{domain}"

def redact_email(email_str):
    user, domain = email_str.split('@', 1)
    if len(user) > 3:
        return f"{user[:2]}{'X' * (len(user) - 3)}{user[-1]}@{domain}"
    return f"{user[0]}XX@{domain}"

def redact_name(name_str):
    parts = name_str.split()
    return ' '.join([f"{p[0]}{'X' * (len(p) - 1)}" for p in parts])

def process_record(data):
    redacted_data = data.copy()
    is_pii = False
    pii_keys = set()
    combinatorial_pii_count = 0
    combinatorial_keys = []

    for key, value in data.items():
        if not isinstance(value, str):
            continue

        if key in ['phone', 'contact'] and PHONE_REGEX.search(value):
            is_pii = True
            pii_keys.add(key)
        elif key == 'aadhar' and AADHAR_REGEX.match(value):
            is_pii = True
            pii_keys.add(key)
        elif key == 'passport' and PASSPORT_REGEX.match(value):
            is_pii = True
            pii_keys.add(key)
        elif key == 'upi_id' and UPI_REGEX.match(value):
            is_pii = True
            pii_keys.add(key)

    if not is_pii:
        if 'email' in data and isinstance(data['email'], str) and EMAIL_REGEX.match(data['email']):
            combinatorial_pii_count += 1
            combinatorial_keys.append('email')
        
        if 'name' in data and isinstance(data['name'], str) and len(data['name'].split()) > 1:
            combinatorial_pii_count += 1
            combinatorial_keys.append('name')
        elif 'first_name' in data and 'last_name' in data:
            combinatorial_pii_count += 1
            combinatorial_keys.extend(['first_name', 'last_name'])

        if 'address' in data:
             combinatorial_pii_count += 1
             combinatorial_keys.append('address')

        if 'ip_address' in data:
            combinatorial_pii_count += 1
            combinatorial_keys.append('ip_address')
        
        if 'device_id' in data:
            combinatorial_pii_count += 1
            combinatorial_keys.append('device_id')
        
        if combinatorial_pii_count > 2:
            is_pii = True
            pii_keys.update(combinatorial_keys)

    if is_pii:
        for key in pii_keys:
            if key not in redacted_data: continue
            value = redacted_data[key]
            if key in ['phone', 'contact']:
                redacted_data[key] = redact_phone(value)
            elif key == 'aadhar':
                redacted_data[key] = redact_aadhar(value)
            elif key == 'passport':
                redacted_data[key] = redact_passport(value)
            elif key == 'upi_id':
                redacted_data[key] = redact_upi(value)
            elif key == 'email':
                redacted_data[key] = redact_email(value)
            elif key in ['name', 'first_name', 'last_name']:
                 if key == 'name':
                     redacted_data[key] = redact_name(value)
                 elif 'first_name' in pii_keys and 'last_name' in pii_keys:
                     redacted_data['first_name'] = f"{redacted_data['first_name'][0]}XXX"
                     redacted_data['last_name'] = f"{redacted_data['last_name'][0]}XXX"
            elif key == 'address':
                redacted_data[key] = "[REDACTED_ADDRESS]"
            elif key in ['ip_address', 'device_id']:
                redacted_data[key] = "[REDACTED_ID]"
                
    return redacted_data, is_pii

def main(input_file, output_file):
    try:
        with open(input_file, mode='r', encoding='utf-8') as infile, \
             open(output_file, mode='w', newline='', encoding='utf-8') as outfile:
            
            reader = csv.DictReader(infile)
            writer = csv.writer(outfile)
            writer.writerow(['record_id', 'redacted_data_json', 'is_pii'])

            # **FIX:** Instead of hardcoding column names, we get them from the file.
            # This makes the script work even if the headers are different.
            if not reader.fieldnames or len(reader.fieldnames) < 2:
                print("Error: CSV file must have at least two columns.")
                return
            
            id_column_name = reader.fieldnames[0]
            json_column_name = reader.fieldnames[1]

            for row in reader:
                record_id = row[id_column_name]
                try:
                    data = json.loads(row[json_column_name])
                except (json.JSONDecodeError, TypeError):
                    data = {}
                
                redacted_data, is_pii = process_record(data)
                
                redacted_json_str = json.dumps(redacted_data)
                writer.writerow([record_id, redacted_json_str, is_pii])

    except FileNotFoundError:
        print(f"Error: Input file not found at {input_file}")
    except Exception as e:
        print(f"An unexpected error occurred: {e}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        print("Usage: python3 detector_divyanshu_topwal.py <input_csv_file>")
        sys.exit(1)
    
    input_csv_file = sys.argv[1]
    output_csv_file = 'redacted_output_divyanshu_topwal.csv'
    main(input_csv_file, output_csv_file)
    print(f"Processing complete. Output written to {output_csv_file}")
