"""Cheap cross-platform runner metrics; never collect environment or command lines."""
from datetime import datetime, timezone
from pathlib import Path
import shutil
import time

import psutil

GIB = 1024 ** 3
MIB = 1024 ** 2


def optional_counter(function):
    try:
        return function()
    except (OSError, RuntimeError, psutil.Error):
        # Some Windows images have PDH counters disabled. Logging must keep
        # working; unavailable values are explicit nulls, never invented zeros.
        return None


class Sampler:
    def __init__(self, root_pid: int, disk_path: Path):
        try:
            self.root = psutil.Process(root_pid)
        except psutil.NoSuchProcess:
            self.root = None
        self.disk_path = disk_path
        self.previous_time = time.monotonic()
        self.previous_io = optional_counter(psutil.disk_io_counters)
        self.previous_net = optional_counter(psutil.net_io_counters)
        optional_counter(psutil.cpu_percent)

    def sample(self, detailed=False):
        now = time.monotonic()
        interval = max(0.001, now-self.previous_time)
        memory = optional_counter(psutil.virtual_memory)
        swap = optional_counter(psutil.swap_memory)
        io = optional_counter(psutil.disk_io_counters)
        network = optional_counter(psutil.net_io_counters)
        disk = optional_counter(lambda: shutil.disk_usage(self.disk_path))
        checkout_disk = optional_counter(lambda: shutil.disk_usage(Path.cwd()))
        result = {
            'utc': datetime.now(timezone.utc).isoformat(timespec='seconds'),
            'cpu_percent': optional_counter(psutil.cpu_percent),
            'cpu_count': psutil.cpu_count() or 1,
            'memory_available_gib': round(memory.available/GIB, 3) if memory else None,
            'memory_used_percent': memory.percent if memory else None,
            'swap_used_gib': round(swap.used/GIB, 3) if swap else None,
            'disk_free_gib': round(disk.free/GIB, 3) if disk else None,
            'checkout_disk_free_gib': round(checkout_disk.free/GIB, 3) if checkout_disk else None,
        }
        for prefix, current, previous, keys in (
            ('disk', io, self.previous_io, ('read_bytes', 'write_bytes')),
            ('network', network, self.previous_net, ('bytes_recv', 'bytes_sent')),
        ):
            for key in keys:
                result[f'{prefix}_{key}_mib_s'] = (round(max(0, getattr(current, key)-getattr(previous, key))/interval/MIB, 3)
                                                        if current is not None and previous is not None else None)
        processes = []
        try:
            if self.root is not None:
                processes = [self.root]+self.root.children(recursive=True)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass
        rss = 0
        count = 0
        for process in processes:
            try:
                rss += process.memory_info().rss
                count += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass
        result.update(process_tree_count=count, process_tree_rss_sum_gib=round(rss/GIB, 3))
        if detailed:
            # Includes compiler children of a detached sccache server as well.
            biggest = []
            compiler_count = 0
            compiler_names = {'clang', 'clang++', 'clang-cl.exe', 'cl.exe', 'rustc', 'rustc.exe', 'lld-link.exe', 'ld.lld', 'mold'}
            for process in psutil.process_iter(['pid', 'name', 'memory_info']):
                try:
                    info = process.info
                    if info['name'] in compiler_names:
                        compiler_count += 1
                    if info['memory_info'] is not None:
                        biggest.append((info['memory_info'].rss, info['pid'], info['name']))
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass
            result['compiler_process_count'] = compiler_count
            result['top_rss'] = [{'pid': pid, 'name': name, 'rss_gib': round(size/GIB, 3)}
                                 for size, pid, name in sorted(biggest, reverse=True)[:3]]
        self.previous_time, self.previous_io, self.previous_net = now, io, network
        return result
