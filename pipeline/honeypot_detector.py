"""Honeypot/vm/sandbox detection patterns."""

VM_INDICATORS: list[tuple[str, str, float]] = [
    ("vmtools", r"VMTools|vmware|vboxguest", 0.9),
    ("cpuid", r"hypervisor", 0.8),
    ("mac_prefix", r"00:05:69|00:0c:29|00:50:56", 0.9),
    ("dmi", r"VirtualBox|VMware|QEMU", 0.85),
    ("scsi", r"VMware|VBOX", 0.7),
    ("memory", r"384MB|1024MB", 0.5),
    ("disk", r"Virtual disk|QEMU HARDDISK", 0.7),
    ("proc_dmi", r"Product Name: VirtualBox", 0.9),
    ("sys_vendor", r"QEMU|innotek|VMware", 0.8),
    ("bios_date", r"01/01/2007|01/01/2011", 0.6),
    ("cpu_model", r"QEMU Virtual", 0.8),
    ("time_drift", r"jiffies", 0.5),
]
SANDBOX_INDICATORS: list[tuple[str, str, float]] = [
    ("cuckoo", "cuckoo|CuckooSandbox", 0.9),
    ("sandboxie", "SbieCtrl|Sandboxie", 0.8),
    ("cw", "CaptureBAT|cwmon", 0.7),
    ("anubis", "Anubis", 0.7),
    ("joebox", "JoeBox|JoeSandbox", 0.8),
    ("fi", "malwr|VxStream", 0.6),
]
FILESYSTEM_PROBE_INDICATORS: list[tuple[str, str, float]] = [
    ("vm_file", r"C:\\windows\\system32\\drivers\\vmmouse", 0.8),
    ("vbox_file", r"VBoxGuest", 0.7),
    ("hgfs", r"hgfs", 0.6),
    ("vbox_sf", r"VBoxSF|vboxsf", 0.6),
]