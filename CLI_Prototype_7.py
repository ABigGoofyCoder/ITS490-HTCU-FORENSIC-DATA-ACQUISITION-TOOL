import os
import subprocess
import winreg
import getpass
import ctypes
import sys
from datetime import datetime, timezone

# ============================
# Core Utilities
# ============================

def write_out(txt, report_path):
    """Global writer to maintain original file structure."""
    if txt is None:
        return
    clean_text = str(txt).replace("\x00", "")
    with open(report_path, "a", encoding="utf-8", errors="backslashreplace") as f:
        f.write(clean_text + "\n")

def filetime_to_dt(filetime):
    try:
        return datetime.fromtimestamp(
            (filetime - 116444736000000000) / 10000000,
            tz=timezone.utc
        ).strftime('%Y-%m-%d %H:%M:%S UTC')
    except:
        return "Unknown"

def launch_toolkit():
    """Sub-menu for tools inside the 'DF RAM Toolkit' folder."""
    base_dir = os.path.dirname(os.path.abspath(__file__))
    toolkit_root = os.path.join(base_dir, "DF RAM Toolkit")

    # Dynamic path for Belkasoft
    is_64bit = sys.maxsize > 2**32
    belk_path = os.path.join("Belk RamCapturer", "x64", "RamCapture64.exe") if is_64bit else \
                os.path.join("Belk RamCapturer", "x86", "RamCapture.exe")

    tools = {
        "1": {"name": "Belkasoft RamCapturer", "path": belk_path},
        "2": {"name": "FTK Imager", "path": os.path.join("FTK Imager", "FTK Imager.exe")},
        "3": {"name": "MagnetRESPONSE", "path": "MagnetRESPONSE.exe"},
        "4": {"name": "Magnet Ram Capture v120", "path": "MRCv120.exe"}
    }

    while True:
        print("\n" + "-"*30)
        print("   Digital Forensic Tools")
        print("-"*30)
        for k, v in tools.items():
            print(f"[{k}] {v['name']}")
        print("[Q] Return to Main Menu")

        choice = input("\nSelect tool: ").strip().upper()
        if choice == 'Q':
            break
        
        if choice in tools:
            full_path = os.path.join(toolkit_root, tools[choice]["path"])
            if os.path.exists(full_path):
                print(f"[*] Launching {tools[choice]['name']} with Elevation...")
                try:
                    # 'runas' is the magic word that fixes WinError 740
                    # 1 is the command for 'Normal Window'
                    ctypes.windll.shell32.ShellExecuteW(None, "runas", full_path, None, None, 1)
                    print("[+] Elevation request sent. Check your taskbar for UAC prompts.")
                except Exception as e:
                    print(f"[!] System Error during launch: {e}")
            else:
                print(f"[!] ERROR: Could not find path:\n    {full_path}")
        else:
            print("[!] Invalid selection.")

# ============================
# bitlocker james
# ============================

def advanced_get_bitlocker_status(target_drive):
    try:
        result = subprocess.run(
            ["manage-bde", "-status", target_drive],
            capture_output=True,
            text=True,
            encoding='cp437', 
            errors='ignore'
        )
        output = result.stdout
        if not output:
            return {"error": "No output from manage-bde"}
        return advanced_parse_bitlocker_output(output)
    except Exception as e:
        return {"error": str(e)}

def advanced_parse_bitlocker_output(output):
    data = {"drives": []}
    current_drive = {}
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("Volume"):
            if current_drive:
                data["drives"].append(current_drive)
            current_drive = {
                "volume": line.replace("Volume", "").strip(),
                "conversion_status": None,
                "percentage_encrypted": None,
                "protection_status": None,
                "encryption_method": None,
                "protection_types": []
            }
        elif "Conversion Status" in line:
            current_drive["conversion_status"] = line.split(":")[-1].strip()
        elif "Percentage Encrypted" in line:
            current_drive["percentage_encrypted"] = line.split(":")[-1].strip()
        elif "Protection Status" in line:
            current_drive["protection_status"] = line.split(":")[-1].strip()
        elif "Encryption Method" in line:
            current_drive["encryption_method"] = line.split(":")[-1].strip()
        elif "Key Protectors" in line:
            continue
        elif line.startswith("TPM") or line.startswith("Numerical Password") or line.startswith("Password"):
            current_drive["protection_types"].append(line)
    if current_drive:
        data["drives"].append(current_drive)
    return data

def advanced_bitlocker_summary(target_drive):
    data = advanced_get_bitlocker_status(target_drive)
    if "error" in data:
        return [data["error"]]
    summary = []
    for drive in data["drives"]:
        summary.append(
            f"{drive['volume']} | Protected: {drive['protection_status']} | Encrypted: {drive['percentage_encrypted']}"
        )
    return summary

def advanced_get_key_protectors(drive_letter):
    try:
        result = subprocess.run(
            ["manage-bde", "-protectors", "-get", drive_letter],
            capture_output=True,
            text=True,
            encoding='cp437',
            errors='ignore'
        )
        return result.stdout if result.stdout else "No protectors found."
    except Exception as e:
        return str(e)

# ============================
# recovery key extraction james
# ============================

def extract_recovery_keys(drive_letter):
    try:
        result = subprocess.run(
            ["manage-bde", "-protectors", "-get", drive_letter],
            capture_output=True,
            text=True,
            encoding='cp437',
            errors='ignore'
        )
        output = result.stdout
        keys = []
        lines = output.splitlines()
        for i, line in enumerate(lines):
            if "Numerical Password" in line:
                key_id, key_value = "Unknown", "Unknown"
                for j in range(i, min(i+15, len(lines))):
                    if "ID:" in lines[j]:
                        key_id = lines[j].split(":")[-1].strip()
                    if "Password:" in lines[j]:
                        key_value = lines[j].split(":")[-1].strip()
                if key_id != "Unknown":
                    keys.append({"id": key_id, "recovery_key": key_value})
        return keys if keys else ["No recovery keys found (TPM-only or restricted)."]
    except Exception as e:
        return [f"Error retrieving recovery keys: {str(e)}"]

# ============================
# recycle bin parser james
# ============================

def parse_recycle_bin(target_drive):
    findings = []
    recycle_root = os.path.join(target_drive, os.sep + "$Recycle.Bin")
    if not os.path.exists(recycle_root):
        return ["Recycle Bin not found or inaccessible."]
    for sid in os.listdir(recycle_root):
        sid_path = os.path.join(recycle_root, sid)
        if not os.path.isdir(sid_path):
            continue
        try:
            for item in os.listdir(sid_path):
                if item.startswith("$I"):
                    i_file_path = os.path.join(sid_path, item)
                    try:
                        with open(i_file_path, "rb") as f:
                            data = f.read()
                        file_size = int.from_bytes(data[8:16], "little")
                        timestamp_raw = int.from_bytes(data[16:24], "little")
                        deletion_time = filetime_to_dt(timestamp_raw)
                        original_path = data[24:].decode("utf-16", errors="ignore").strip("\x00")
                        findings.append({
                            "sid": sid, "file_size": file_size,
                            "deleted_time": deletion_time, "original_path": original_path
                        })
                    except: continue
        except: continue
    return findings if findings else ["No deleted file artifacts found."]

# ============================
# System Helpers
# ============================

def get_system_users(target_drive):
    current_user = getpass.getuser()
    profiles = []
    users_path = os.path.join(target_drive, os.sep + "Users")
    if os.path.exists(users_path):
        try:
            profiles = [d for d in os.listdir(users_path) if os.path.isdir(os.path.join(users_path, d)) 
                        and d.lower() not in ['public', 'all users', 'default', 'default user']]
        except: profiles = ["Access Denied"]
    return current_user, profiles

def classify_drive(drive_letter):
    # 1. Check if this is the active OS drive first
    system_drive = os.getenv('SystemDrive', 'C:').upper().strip(":")
    target_letter = drive_letter.upper().strip(":")
    
    if target_letter == system_drive:
        return "SYSTEM (LIVE)"
    
    # 2. If it's NOT the live drive, check if it has Windows files (Offline System)
    hive_path = os.path.join(drive_letter, os.sep, "Windows", "System32", "config", "SOFTWARE")
    if os.path.exists(hive_path):
        return "SYSTEM (OFFLINE)"
    
    # 3. Otherwise, it's just data
    return "STORAGE/DATA"

def get_target_drive():
    """Identifies drives and provides letter-based options for tools or exit."""
    while True:
        drives = []
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
            if bitmask & (1 << (ord(letter) - ord('A'))):
                path = f"{letter}:"
                if ctypes.windll.kernel32.GetDriveTypeW(path + "\\") in [2, 3]: 
                    drives.append(path)

        print("\n" + "="*55 + "\n   TARGET DEVICE IDENTIFICATION\n" + "="*55)
        
        # List detected drives numerically
        for i, path in enumerate(drives): 
            print(f"[{i}] {path} | {classify_drive(path)}")
        
        print("-" * 55)
        print("[T] Launch Tool from DF RAM Toolkit")
        print("[X] Exit Program")

        selection = input("\nSelect Index or Action: ").strip().upper()

        # Handle Letter Actions
        if selection == 'X':
            print("[*] Exiting...")
            sys.exit()
        
        if selection == 'T':
            launch_toolkit()
            continue # Returns to drive selection after closing toolkit

        # Handle Numeric Drive Selection
        try:
            idx = int(selection)
            if 0 <= idx < len(drives):
                return drives[idx]
            else:
                print(f"[!] Invalid index. Please select 0-{len(drives)-1}")
        except ValueError:
            print("[!] Invalid input. Use numbers for drives or T/X for actions.")

def get_registry_apps(target_drive, drive_type):
    apps = []
    temp_key_name = "OFFLINE_HIVE_TRIAGE"
    reg_paths = [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                 r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"]

    # Determine if we are Live or Offline
    is_offline = (drive_type == "SYSTEM (OFFLINE)")
    
    if is_offline:
        # OFFLINE LOGIC: Must mount the hive file
        hive_path = os.path.join(target_drive, os.sep + "Windows", "System32", "config", "SOFTWARE")
        try:
            subprocess.run(['reg', 'load', f'HKLM\\{temp_key_name}', hive_path], 
                           capture_output=True, check=True)
            search_paths = [p.replace("SOFTWARE", temp_key_name) for p in reg_paths]
        except:
            return [] 
    else:
        # LIVE LOGIC: Use standard registry paths (No 'reg load' needed!)
        search_paths = reg_paths

    for path in search_paths:
        try:
            # We use winreg.ConnectRegistry to ensure we hit the local machine correctly
            reg_connection = winreg.ConnectRegistry(None, winreg.HKEY_LOCAL_MACHINE)
            with winreg.OpenKey(reg_connection, path) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, subkey_name) as subkey:
                            # 1. Get Application Name
                            name = winreg.QueryValueEx(subkey, "DisplayName")[0]
                            
                            # 2. Get Install Date (Registry format: YYYYMMDD)
                            try:
                                raw_date = winreg.QueryValueEx(subkey, "InstallDate")[0]
                                ins_date = f"{raw_date[:4]}-{raw_date[4:6]}-{raw_date[6:8]}" if len(raw_date) == 8 else "N/A"
                            except:
                                ins_date = "N/A"

                            # 3. Get Publisher (New forensic data point)
                            try:
                                pub = winreg.QueryValueEx(subkey, "Publisher")[0]
                                display_name = f"{name} ({pub})"
                            except:
                                display_name = name

                            # 5 columns: Name, Mod (N/A), Install, Size (N/A), Path
                            apps.append((display_name, "N/A", ins_date, "N/A", "Registry Artifact"))
                    except: continue
        except: continue

    if is_offline:
        try:
            subprocess.run(['reg', 'unload', f'HKLM\\{temp_key_name}'], capture_output=True, check=True)
        except: pass

    return apps

def total_filesystem_search(target_drive, max_depth=None, ignore_os=False):
    findings = []
    root_path = target_drive + os.sep
    count = 0
    os_noise = [os.path.join(target_drive, os.sep + "Windows").lower(), 
                os.path.join(target_drive, os.sep + "System Volume Information").lower(),
                os.path.join(target_drive, os.sep + "ProgramData", "Microsoft").lower()]

    print(f"[*] Starting File Search... Items found: 0", end='\r')
    for root, dirs, files in os.walk(root_path):
        if ignore_os and any(root.lower().startswith(noise) for noise in os_noise):
            del dirs[:]; continue
        if max_depth is not None:
            depth = root[len(root_path):].count(os.sep)
            if depth >= max_depth:
                del dirs[:]; continue
        for f in files:
            if f.lower().endswith('.exe'):
                count += 1
                if count % 20 == 0: print(f"[*] Starting File Search... Items found: {count}", end='\r')
                full_path = os.path.join(root, f)
                try:
                    stats = os.stat(full_path)
                    # Use Creation Time as 'Install Date' and Modification Time as 'Date Modified'
                    created = datetime.fromtimestamp(stats.st_ctime).strftime('%Y-%m-%d %H:%M')
                    modified = datetime.fromtimestamp(stats.st_mtime).strftime('%Y-%m-%d %H:%M')
                    
                    # Convert bytes to readable MB/KB
                    raw_size = stats.st_size
                    if raw_size > 1024 * 1024:
                        size_str = f"{raw_size / (1024*1024):.2f} MB"
                    else:
                        size_str = f"{raw_size / 1024:.2f} KB"

                    # Adding new columns
                    findings.append((f, modified, created, size_str, full_path))
                except: continue
    print(f"\n[+] Scan Complete. Found {count} executables.")
    return findings

# ============================
# Modular Execution Phases
# ============================

def setup_report_file(target, d_type, all_profiles):
    """Handles file naming and folder setup."""
    default_name = f"Triage_{target[0]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    user_filename = input(f"\nName your report (Enter for default: {default_name}): ").strip()
    filename = (user_filename if user_filename else default_name) + ".txt"
    
    script_dir = os.path.dirname(os.path.abspath(__file__))
    out_dir = os.path.join(script_dir, "Output")
    if not os.path.exists(out_dir): os.makedirs(out_dir)
    
    report_path = os.path.join(out_dir, filename)
    write_out(f"FORENSIC TRIAGE REPORT: {target}\nGenerated: {datetime.now()}\nDrive Class: {d_type}\nUsers: {all_profiles}\n" + "="*80, report_path)
    return report_path, filename

def get_user_scan_config(d_type):
    """Captures scan mode inputs from user."""
    print("\n--- SELECT SCAN MODE ---")
    print("[1] Quick (Depth 3) [2] Deep (No Limit) [3] Exhaustive [4] Custom")
    
    choice = input("\nChoice: ").strip()
    
    is_storage = (d_type == "STORAGE/DATA")
    do_bitlocker = not is_storage
    do_recycle = True 
    
    mode_config = {
        "1": {"depth": 3, "filter": True},
        "2": {"depth": None, "filter": True},
        "3": {"depth": None, "filter": False}
    }
    
    config = mode_config.get(choice, {"depth": None, "filter": True})
    search_depth, filter_os = config["depth"], config["filter"]

    if choice == "4":
        if not is_storage: 
            do_bitlocker = input("Check BitLocker? (y/n): ").lower() == 'y'
        d_in = input("Enter max depth (0 for unlimited): ")
        search_depth = int(d_in) if d_in != "0" else None
        filter_os = input("Ignore Windows OS noise? (y/n): ").lower() == 'y'
        do_recycle = input("Check Recycle Bin? (y/n): ").lower() == 'y'
        
    return do_bitlocker, search_depth, filter_os, do_recycle

def run_bitlocker_analysis(target, report_path):
    """Logic for BitLocker status and key extraction."""
    print("[*] Investigating BitLocker...")
    try:
        res = subprocess.check_output(["manage-bde", "-status", target], text=True, encoding='cp437', errors='ignore')
        write_out("BITLOCKER STATUS:\n" + res + "\n" + "="*80, report_path)
        print("[+] BITLOCKER STATUS: Access Granted.")
    except:
        write_out("BITLOCKER STATUS: Access Denied.\n" + "="*80, report_path)
        print("[+] BITLOCKER STATUS: Access Denied.")

    print("[*] Parsing detailed BitLocker data...")
    adv_summary = advanced_bitlocker_summary(target)
    write_out("\nADVANCED BITLOCKER SUMMARY:", report_path)
    if isinstance(adv_summary, dict) and "error" in adv_summary:
        write_out(adv_summary["error"], report_path)
    else:
        for line in adv_summary: write_out(line, report_path)

    write_out("\nKEY PROTECTORS:", report_path)
    write_out(advanced_get_key_protectors(target), report_path)

    write_out("\nBITLOCKER RECOVERY KEYS:", report_path)
    recovery_keys = extract_recovery_keys(target)
    if isinstance(recovery_keys, list):
        if len(recovery_keys) > 0 and isinstance(recovery_keys[0], dict):
            for key in recovery_keys:
                write_out(f"Key ID: {key['id']}\nRecovery Key: {key['recovery_key']}\n" + "-"*60, report_path)
        else:
            for msg in recovery_keys: write_out(msg, report_path)

def run_artifact_collection(target, d_type, do_recycle, search_depth, filter_os, report_path):
    """Collects Registry and Filesystem artifacts separately."""
    reg_findings = []
    file_findings = []

    # 1. Registry
    if "SYSTEM" in d_type:
        print("[*] Extracting Registry Applications...")
        reg_findings = get_registry_apps(target, d_type)
    
    # 2. Filesystem
    file_findings = total_filesystem_search(target, max_depth=search_depth, ignore_os=filter_os)

    if do_recycle:
        print("[*] Analyzing Recycle Bin for deleted artifacts...")
        recycle_data = parse_recycle_bin(target)
        write_out("\nRECYCLE BIN ARTIFACTS:\n" + "="*80, report_path)
        if isinstance(recycle_data, list) and len(recycle_data) > 0:
            if isinstance(recycle_data[0], dict):
                for item in recycle_data:
                    write_out(f"User SID: {item['sid']} | Deleted: {item['deleted_time']} | Size: {item['file_size']} bytes\n"
                              f"Original Path: {item['original_path']}\n" + "-"*80, report_path)
            else:
                for msg in recycle_data: write_out(msg, report_path)
        else:
            write_out("No recycle bin data available.", report_path)
    else:
        print("[!] Skipping Recycle Bin analysis.")
        
    return reg_findings, file_findings

def finalize_report(reg_list, file_list, report_path):
    """Writes the final report with separate sections and accurate counts."""
    print("[*] Compiling findings to report file...")
    
    # --- SUMMARY BLOCK ---
    write_out("\n" + "="*50, report_path)
    write_out("  ARTIFACT SUMMARY", report_path)
    write_out(f"  Registry-Installed Apps: {len(reg_list)}", report_path)
    write_out(f"  Filesystem Executables:  {len(file_list)}", report_path)
    write_out("="*50 + "\n", report_path)

    header = f"{'Application/Binary':<35} | {'Date Modified':<17} | {'Install Date':<17} | {'Size':<12} | {'Path'}"

    # --- SECTION 1: REGISTRY ---
    write_out("SECTION 1: REGISTRY INSTALLED APPLICATIONS", report_path)
    write_out(header, report_path)
    write_out("-" * 145, report_path)
    for name, mod, ins, sz, path in reg_list:
        write_out(f"{str(name)[:34]:<35} | {mod:<17} | {ins:<17} | {sz:<12} | {path}", report_path)

    # --- SECTION 2: FILESYSTEM ---
    write_out("\nSECTION 2: FILESYSTEM EXECUTABLES", report_path)
    write_out(header, report_path)
    write_out("-" * 145, report_path)
    seen = set()
    for name, mod, ins, sz, path in file_list:
        if path not in seen:
            write_out(f"{str(name)[:34]:<35} | {mod:<17} | {ins:<17} | {sz:<12} | {path}", report_path)
            seen.add(path)

# ============================
# Main Execution (Refactored)
# ============================

def main():
    if not ctypes.windll.shell32.IsUserAnAdmin():
        print("\n[!] WARNING: Script not running as Administrator.\n")

    while True:  
        print("\n=========================================================")
        print("   WINDOWS FORENSIC TRIAGE & IDENTIFICATION TOOL")
        print("=========================================================")

        target = get_target_drive() 
        
        d_type = classify_drive(target)
        live_user, all_profiles = get_system_users(target)
        
        print(f"\n[!] CURRENT LOGGED IN USER: {live_user}")
        print(f"[!] DETECTED USER PROFILES ON DRIVE: {', '.join(all_profiles)}")

        # Configure and execute the scan
        do_bitlocker, search_depth, filter_os, do_recycle = get_user_scan_config(d_type)
        report_path, filename = setup_report_file(target, d_type, all_profiles)

        if do_bitlocker:
            run_bitlocker_analysis(target, report_path)

        reg_apps, file_exes = run_artifact_collection(target, d_type, do_recycle, search_depth, filter_os, report_path)
        
        # CLI SUMMARY BLOCK
        print("\n" + "="*50)
        print("   ARTIFACT SUMMARY")
        print(f"   Registry-Installed Apps: {len(reg_apps)}")
        print(f"   Filesystem Executables:  {len(file_exes)}")
        print("="*50 + "\n")

        finalize_report(reg_apps, file_exes, report_path)

        print(f"\n[+] SUCCESS: Saved to Output\\{filename}")
        print("[*] Returning to Device Selection...")

if __name__ == "__main__":
    main()