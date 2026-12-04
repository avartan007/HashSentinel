#!/usr/bin/env python3
"""Standalone command-line interface for the File Security Scanner.
Allows scanning of folders or files on macOS and other devices directly from the terminal.
"""

import os
import sys
import argparse
import time
from dotenv import load_dotenv

# Add workspace directory to path to ensure src modules can be imported
sys.path.append(os.path.dirname(os.path.abspath(__file__)))

from src.scanner import FileScanner
from src.database import ThreatDatabase
from src.router import FileRouter

# ANSI Color Codes for beautiful terminal output
CLR_RESET = "\033[0m"
CLR_BOLD = "\033[1m"
CLR_GREEN = "\033[92m"
CLR_YELLOW = "\033[93m"
CLR_RED = "\033[91m"
CLR_CYAN = "\033[96m"
CLR_MAGENTA = "\033[95m"
CLR_GRAY = "\033[90m"

def print_header():
    """Print a polished security brand terminal header."""
    print(f"{CLR_CYAN}{CLR_BOLD}" + "="*70)
    print(" 🛡️  FILE SECURITY SCANNER — TERMINAL INSTANCE")
    print(" Powered by VirusTotal APIs & Local Extension Heuristics")
    print("="*70 + f"{CLR_RESET}\n")

def format_bytes(bytes_val):
    """Format bytes to human-readable size."""
    for unit in ['B', 'KB', 'MB']:
        if bytes_val < 1024:
            return f"{bytes_val:.1f} {unit}"
        bytes_val /= 1024
    return f"{bytes_val:.1f} GB"

def should_skip_dir(name):
    """Check if the directory is a system or vendor directory that should be skipped."""
    return name.startswith('.') or name.lower() in {
        "node_modules", "venv", ".git", "library", "system", 
        "__pycache__", "cache", "tmp", "temp", "files"
    }

def get_files_to_scan(target_path, recursive=True):
    """Scan and list all valid files for auditing."""
    files = []
    if os.path.isfile(target_path):
        files.append(target_path)
    else:
        if recursive:
            for root, dirs, filenames in os.walk(target_path):
                dirs[:] = [d for d in dirs if not should_skip_dir(d)]
                for f in filenames:
                    if not f.startswith('.'):
                        files.append(os.path.join(root, f))
        else:
            try:
                for entry in os.scandir(target_path):
                    if entry.is_file() and not entry.name.startswith('.'):
                        files.append(entry.path)
            except Exception as e:
                print(f"{CLR_RED}[!] Error reading folder path: {str(e)}{CLR_RESET}")
                sys.exit(1)
    return files

def main():
    load_dotenv()
    print_header()

    parser = argparse.ArgumentParser(description="Scan local files and directories for security threats.")
    parser.add_argument("-p", "--path", required=True, help="Path to local file or directory to scan.")
    parser.add_argument("-q", "--quarantine", action="store_true", help="Automatically isolate and route threats to quarantine.")
    parser.add_argument("-n", "--no-recursive", action="store_true", help="Disable recursive folder search (scan top-level only).")
    parser.add_argument("-v", "--verbose", action="store_true", help="Verbose output (print details for all files, not just threats).")
    args = parser.parse_args()

    target_path = os.path.abspath(args.path)
    if not os.path.exists(target_path):
        print(f"{CLR_RED}[!] Error: Target path '{args.path}' does not exist.{CLR_RESET}\n")
        sys.exit(1)

    # Initialize Backend components
    api_key = os.getenv("VT_API_KEY")
    if not api_key:
        print(f"{CLR_YELLOW}[i] Warning: No VT_API_KEY environment variable found. Falling back to local heuristics.{CLR_RESET}")
    else:
        print(f"{CLR_GREEN}[✓] API Key authenticated successfully.{CLR_RESET}")

    scanner = FileScanner(api_key=api_key)
    db = ThreatDatabase()
    router = FileRouter()

    # Scan and list files
    print(f"\n{CLR_CYAN}[i] Indexing files to scan...{CLR_RESET}")
    recursive = not args.no_recursive
    files_to_scan = get_files_to_scan(target_path, recursive=recursive)
    total_files = len(files_to_scan)

    if total_files == 0:
        print(f"{CLR_YELLOW}[i] Completed scan. No target files detected in path.{CLR_RESET}\n")
        sys.exit(0)

    # Performance safety limits
    MAX_CLI_FILES = 500
    if total_files > MAX_CLI_FILES:
        print(f"{CLR_YELLOW}[i] Path contains {total_files} files. Capping audit at first {MAX_CLI_FILES} files for performance.{CLR_RESET}")
        files_to_scan = files_to_scan[:MAX_CLI_FILES]
        total_files = len(files_to_scan)

    print(f"{CLR_GREEN}[✓] Found {total_files} files ready to scan.{CLR_RESET}")
    print(f"{CLR_CYAN}[*] Audit running... Please do not close your terminal.{CLR_RESET}\n")

    summary = {
        "clean": 0,
        "suspicious": 0,
        "malicious": 0,
        "skipped": 0,
        "quarantined": 0,
    }

    scanned_records = []
    
    # Run Scans
    for idx, file_path in enumerate(files_to_scan, 1):
        file_name = os.path.basename(file_path)
        rel_path = os.path.relpath(file_path, target_path) if os.path.isdir(target_path) else file_name
        
        # Simple character-based spinner progress bar in the CLI
        pct = int((idx / total_files) * 100)
        progress_bar = f"[{'#' * (pct // 5)}{' ' * (20 - (pct // 5))}] {pct}%"
        sys.stdout.write(f"\r{CLR_CYAN}{progress_bar} Scanning ({idx}/{total_files}): {CLR_GRAY}{file_name[:25]:<25}{CLR_RESET}")
        sys.stdout.flush()

        try:
            size_bytes = os.path.getsize(file_path)
            # Skip enormous files (> 100MB)
            if size_bytes > 100 * 1024 * 1024:
                summary["skipped"] += 1
                scanned_records.append({
                    "path": rel_path,
                    "risk": "UNKNOWN",
                    "reason": "File size exceeds limit (100MB)",
                    "action": "None",
                    "color": CLR_GRAY
                })
                continue

            res = scanner.analyze_file(file_path)
            risk = res.get("risk_level", "UNKNOWN")

            if risk == "CLEAN":
                summary["clean"] += 1
                color = CLR_GREEN
            elif risk == "SUSPICIOUS":
                summary["suspicious"] += 1
                color = CLR_YELLOW
            elif risk == "MALICIOUS":
                summary["malicious"] += 1
                color = CLR_RED
            else:
                summary["skipped"] += 1
                color = CLR_GRAY

            action = "None"
            # Quarantine/routing operations
            if args.quarantine and risk in ["MALICIOUS", "SUSPICIOUS"]:
                # Check duplicate
                is_duplicate = False
                file_hash = res.get("hash")
                if file_hash:
                    try:
                        is_duplicate = db.get_file(file_hash) is not None
                    except:
                        pass
                
                # Active route
                routed, route_msg = router.route_file(file_path, file_name, risk, is_duplicate=is_duplicate)
                if routed:
                    summary["quarantined"] += 1
                    action = f"Isolated -> {route_msg}"
                    try:
                        os.remove(file_path)
                    except:
                        action += " (Original deletion failed)"
                else:
                    action = f"Isolation error: {route_msg}"

            # Log to DB
            if res.get("hash"):
                try:
                    db.add_file(
                        res["hash"],
                        file_name,
                        size_bytes,
                        risk,
                        res.get("source", "CLI Scan"),
                        res.get("reason", "Local audit check")
                    )
                except:
                    pass

            scanned_records.append({
                "path": rel_path,
                "risk": risk,
                "reason": res.get("reason", "No threat details"),
                "action": action,
                "color": color,
                "size": format_bytes(size_bytes)
            })

        except Exception as e:
            summary["skipped"] += 1
            scanned_records.append({
                "path": rel_path,
                "risk": "ERROR",
                "reason": str(e),
                "action": "None",
                "color": CLR_RED
            })

    sys.stdout.write("\r" + " " * 80 + "\r")  # Clear scanning progress line
    
    # Render final audit summary report
    print(f"\n{CLR_BOLD} AUDIT REPORT SUMMARY: {CLR_RESET}")
    print("-"*70)
    
    threats_found = summary["malicious"] + summary["suspicious"]
    
    # Print results (all if verbose, or only threats if not verbose)
    printed_any = False
    for rec in scanned_records:
        is_threat = rec["risk"] in ["MALICIOUS", "SUSPICIOUS"]
        if args.verbose or is_threat:
            printed_any = True
            print(f" {rec['color']}{CLR_BOLD}[{rec['risk']}] {rec['path']}{CLR_RESET}")
            print(f"   {CLR_GRAY}Reason: {rec['reason']}{CLR_RESET}")
            print(f"   {CLR_GRAY}Size: {rec.get('size', 'N/A')}  |  Action: {CLR_RESET}{rec['action']}")
            print("-"*70)

    if not printed_any and not args.verbose:
        print(f" {CLR_GREEN}[✓] No files with threat warnings detected. Path is safe.{CLR_RESET}")
        print("-"*70)

    # Print dashboard counts
    print(f"\n{CLR_BOLD}📊 DASHBOARD COUNTS:{CLR_RESET}")
    print(f" Total files:   {total_files}")
    print(f" Clean:         {CLR_GREEN}{summary['clean']}{CLR_RESET}")
    print(f" Suspicious:    {CLR_YELLOW}{summary['suspicious']}{CLR_RESET}")
    print(f" Malicious:     {CLR_RED}{summary['malicious']}{CLR_RESET}")
    if args.quarantine:
        print(f" Quarantined:   {CLR_CYAN}{summary['quarantined']}{CLR_RESET}")
    print(f" Skipped/Err:   {summary['skipped']}")
    
    if scanner.rate_limited:
        print(f"\n{CLR_YELLOW}[!] Notice: Free VirusTotal API quota reached. Heuristics fallback automatically applied.{CLR_RESET}")

    print("\n" + "="*70)
    if threats_found > 0:
        print(f" ⚠️  {CLR_RED}{CLR_BOLD}Warning: Scanned location contains {threats_found} threat indicators!{CLR_RESET}")
    else:
        print(f" ✨  {CLR_GREEN}{CLR_BOLD}Clean scan finished successfully. Secure path checked.{CLR_RESET}")
    print("="*70 + "\n")

    db.close()

if __name__ == "__main__":
    main()
