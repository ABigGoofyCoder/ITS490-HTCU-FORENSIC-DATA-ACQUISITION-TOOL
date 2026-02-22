import os
import subprocess
import winreg
import getpass
import ctypes
from datetime import datetime

# -----------------------------
# 1. System & User Discovery
# -----------------------------

def get_system_users(target_drive):
    """Detects active user and crawls \\Users folder for profile artifacts."""
    current_user = getpass.getuser()
    profiles = []
    users_path = os.path.join(target_drive, os.sep + "Users")
    if os.path.exists(users_path):
        try:
            profiles = [d for d in os.listdir(users_path) if os.path.isdir(os.path.join(users_path, d)) 
                        and d.lower() not in ['public', 'all users', 'default', 'default user']]
        except: 
            profiles = ["Access Denied"]
    return current_user, profiles

def classify_drive(drive_letter):
    """Determines if the target is a boot drive or storage."""
    hive_path = os.path.join(drive_letter, os.sep + "Windows", "System32", "config", "SOFTWARE")
    if os.path.exists(hive_path): return "SYSTEM (OFFLINE)"
    if drive_letter.upper() == os.getenv('SystemDrive', 'C:').upper(): return "SYSTEM (LIVE)"
    return "STORAGE/DATA"

def get_target_drive():
    """Logical drive detection and selection."""
    drives = []
    bitmask = ctypes.windll.kernel32.GetLogicalDrives()
    for letter in "ABCDEFGHIJKLMNOPQRSTUVWXYZ":
        if bitmask & (1 << (ord(letter) - ord('A'))):
            path = f"{letter}:"
            if ctypes.windll.kernel32.GetDriveTypeW(path + "\\") in [2, 3]: 
                drives.append(path)
    
    print("\n" + "="*55 + "\n   STEP 1: TARGET DEVICE IDENTIFICATION\n" + "="*55)
    for i, path in enumerate(drives): 
        print(f"[{i}] {path} | {classify_drive(path)}")
    
    idx = int(input("\nSelect index: "))
    return drives[idx]

# -----------------------------
# 2. Forensic Discovery Modules
# -----------------------------

def get_registry_apps(target_drive, drive_type):
    """Extracts installed apps from the Registry (Live or Mounted Hive)."""
    apps = []
    temp_key = "OFFLINE_HIVE_TRIAGE"
    reg_paths = [r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
                 r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"]
    
    if drive_type == "SYSTEM (OFFLINE)":
        hive_path = os.path.join(target_drive, os.sep + "Windows", "System32", "config", "SOFTWARE")
        try:
            subprocess.run(['reg', 'load', f'HKLM\\{temp_key}', hive_path], capture_output=True, check=True)
            search_paths = [p.replace("SOFTWARE", temp_key) for p in reg_paths]
        except: return []
    else: 
        search_paths = reg_paths

    for path in search_paths:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, path) as key:
                for i in range(winreg.QueryInfoKey(key)[0]):
                    try:
                        subkey_name = winreg.EnumKey(key, i)
                        with winreg.OpenKey(key, subkey_name) as subkey:
                            name = winreg.QueryValueEx(subkey, "DisplayName")[0]
                            apps.append((name, "Registry Artifact", "Installed"))
                    except: continue
        except: continue

    if drive_type == "SYSTEM (OFFLINE)":
        subprocess.run(['reg', 'unload', f'HKLM\\{temp_key}'], capture_output=True, check=True)
    return apps

def total_filesystem_search(target_drive, max_depth=None, ignore_os=False):
    """Exhaustive .exe search with optional OS noise filtering."""
    findings = []
    root_path = target_drive + os.sep
    count = 0
    
    # Folders to skip if ignore_os is True
    os_noise = [
        os.path.join(target_drive, os.sep + "Windows").lower(),
        os.path.join(target_drive, os.sep + "System Volume Information").lower(),
        os.path.join(target_drive, os.sep + "$Recycle.Bin").lower(),
        os.path.join(target_drive, os.sep + "ProgramData", "Microsoft").lower()
    ]

    print(f"[*] Starting File Search... Items found: 0", end='\r')
    
    for root, dirs, files in os.walk(root_path):
        # Noise Filtering
        if ignore_os:
            if any(root.lower().startswith(noise) for noise in os_noise):
                del dirs[:] # Don't go deeper into OS folders
                continue

        if max_depth is not None:
            depth = root[len(root_path):].count(os.sep)
            if depth >= max_depth:
                del dirs[:]; continue
        
        for f in files:
            if f.lower().endswith('.exe'):
                count += 1
                if count % 20 == 0: 
                    print(f"[*] Starting File Search... Items found: {count}", end='\r')
                
                full_path = os.path.join(root, f)
                try:
                    dt = datetime.fromtimestamp(os.path.getmtime(full_path)).strftime('%Y-%m-%d %H:%M')
                    findings.append((f, dt, full_path))
                except: continue
                
    print(f"\n[+] Scan Complete. Found {count} executables.")
    return findings

# -----------------------------
# 3. Main Execution Controller
# -----------------------------

def main():
    print("=========================================================\n   WINDOWS FORENSIC TRIAGE & IDENTIFICATION TOOL\n=========================================================")
    
    target = get_target_drive()
    d_type = classify_drive(target)
    live_user, all_profiles = get_system_users(target)
    
    print(f"\n[!] CURRENT LOGGED IN USER: {live_user}")
    print(f"[!] DETECTED USER PROFILES ON DRIVE: {', '.join(all_profiles)}")

    # Output Setup
    default_name = f"Triage_{target[0]}_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    user_filename = input(f"\nName your report (Enter for default: {default_name}): ").strip()
    filename = (user_filename if user_filename else default_name) + ".txt"
    
    script_dir = os.path.dirname(os.path.abspath(__file__))
    out_dir = os.path.join(script_dir, "Output")
    if not os.path.exists(out_dir): os.makedirs(out_dir)
    report_path = os.path.join(out_dir, filename)

    def write_out(txt):
        with open(report_path, "a", encoding="utf-8") as f: f.write(txt + "\n")

    # Metadata
    write_out(f"FORENSIC TRIAGE REPORT: {target}\nGenerated: {datetime.now()}\nDrive Class: {d_type}\nUsers: {all_profiles}\n" + "="*80)

    print("\n--- SELECT SCAN MODE ---")
    print("[1] Quick (Depth 3) [2] Deep (Full Scan) [3] Exhaustive (No Limit) [4] Custom")
    mode = input("\nChoice: ")
    
    is_storage = (d_type == "STORAGE/DATA")
    do_bitlocker = not is_storage
    search_depth = {"1": 3, "2": None, "3": None}.get(mode, None)
    filter_os = True # Default for standard modes to reduce noise

    if mode == "4":
        if not is_storage: 
            do_bitlocker = input("Check BitLocker? (y/n): ").lower() == 'y'
        d_in = input("Enter max depth (0 for unlimited): ")
        search_depth = int(d_in) if d_in != "0" else None
        filter_os = input("Ignore Windows OS noise? (y/n): ").lower() == 'y'

    if do_bitlocker:
        print("[*] Investigating BitLocker...")
        try:
            res = subprocess.check_output(["manage-bde", "-status", target], text=True)
            write_out("BITLOCKER STATUS:\n" + res + "\n" + "="*80)
        except: write_out("BITLOCKER STATUS: Access Denied.\n" + "="*80)

    findings = []
    if "SYSTEM" in d_type:
        print("[*] Extracting Registry Applications...")
        findings += get_registry_apps(target, d_type)
    
    findings += total_filesystem_search(target, max_depth=search_depth, ignore_os=filter_os)

    print("[*] Compiling findings to report file...")
    write_out(f"{'Application/Binary':<40} | {'Date Modified':<18} | {'Path'}\n" + "-"*110)
    
    seen = set()
    for name, date, path in findings:
        if path not in seen:
            write_out(f"{str(name)[:39]:<40} | {str(date):<18} | {path}")
            seen.add(path)

    print(f"\n[+] SUCCESS: Saved to Output\\{filename}\n=========================================================")
    input("Press Enter to Exit...")

if __name__ == "__main__":
    main()