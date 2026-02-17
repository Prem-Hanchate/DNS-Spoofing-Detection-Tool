#!/usr/bin/env python3
"""
DNS Spoofing Detection Tool
---------------------------
A network security tool that monitors DNS traffic and detects potential DNS spoofing attacks
by comparing resolved IPs with trusted DNS servers.

Author: Security Tool
Date: 2026
"""

from scapy.all import sniff, DNSRR, DNSQR, IP
import dns.resolver
from colorama import Fore, Style, init
import logging
from datetime import datetime
import sys
import signal
from collections import defaultdict
import json
import os

# Initialize colorama for cross-platform color support
init(autoreset=True)


class DNSSpoofingDetector:
    """Main class for detecting DNS spoofing attacks"""
    
    def __init__(self, trusted_dns_servers=None, log_file="dns_alerts.log", verbose=True):
        """
        Initialize the DNS Spoofing Detector
        
        Args:
            trusted_dns_servers (list): List of trusted DNS servers to verify against
            log_file (str): Path to the log file for saving alerts
            verbose (bool): Enable verbose output
        """
        self.trusted_dns_servers = trusted_dns_servers or ['8.8.8.8', '1.1.1.1', '8.8.4.4']
        self.log_file = log_file
        self.verbose = verbose
        
        # Statistics tracking
        self.stats = {
            'packets_analyzed': 0,
            'alerts_triggered': 0,
            'domains_checked': set(),
            'spoofed_domains': set()
        }
        
        # Cache for verified domains to reduce DNS queries
        self.dns_cache = {}
        self.cache_timeout = 300  # 5 minutes
        
        # Setup logging
        self._setup_logging()
        
        # Register signal handler for graceful shutdown
        signal.signal(signal.SIGINT, self._signal_handler)
        
        self.running = True
        
    def _setup_logging(self):
        """Configure logging to both file and console"""
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(self.log_file),
                logging.StreamHandler(sys.stdout)
            ]
        )
        self.logger = logging.getLogger(__name__)
        
    def _signal_handler(self, sig, frame):
        """Handle Ctrl+C gracefully"""
        print(f"\n{Fore.CYAN}{'='*70}")
        print(f"{Fore.CYAN}Shutting down DNS Spoofing Detection Tool...")
        print(f"{Fore.CYAN}{'='*70}")
        self.running = False
        self._display_statistics()
        self._save_statistics()
        sys.exit(0)
    
    def verify_dns(self, domain, suspicious_ip):
        """
        Verify DNS response against trusted DNS servers
        
        Args:
            domain (str): Domain name to verify
            suspicious_ip (str): IP address received in the DNS response
            
        Returns:
            bool: True if spoofing detected, False otherwise
        """
        try:
            # Skip verification for invalid domains
            if not domain or domain == '':
                return False
            
            # Check cache first
            cache_key = f"{domain}:{suspicious_ip}"
            if cache_key in self.dns_cache:
                cached_time, is_spoofed = self.dns_cache[cache_key]
                if (datetime.now() - cached_time).seconds < self.cache_timeout:
                    return is_spoofed
            
            # Query trusted DNS servers
            resolver = dns.resolver.Resolver()
            resolver.timeout = 2
            resolver.lifetime = 2
            
            trusted_ips = set()
            for dns_server in self.trusted_dns_servers:
                try:
                    resolver.nameservers = [dns_server]
                    answers = resolver.resolve(domain, 'A')
                    trusted_ips.update([answer.to_text() for answer in answers])
                except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.Timeout):
                    continue
                except Exception as e:
                    if self.verbose:
                        self.logger.debug(f"Error querying {dns_server} for {domain}: {str(e)}")
                    continue
            
            # Compare suspicious IP with trusted IPs
            is_spoofed = False
            if trusted_ips and suspicious_ip not in trusted_ips:
                is_spoofed = True
                self._trigger_alert(domain, suspicious_ip, trusted_ips)
            
            # Update cache
            self.dns_cache[cache_key] = (datetime.now(), is_spoofed)
            
            return is_spoofed
            
        except Exception as e:
            if self.verbose:
                self.logger.error(f"Error verifying DNS for {domain}: {str(e)}")
            return False
    
    def _trigger_alert(self, domain, suspicious_ip, trusted_ips):
        """
        Trigger and log a DNS spoofing alert
        
        Args:
            domain (str): Domain name
            suspicious_ip (str): Suspicious IP address
            trusted_ips (set): Set of trusted IP addresses
        """
        self.stats['alerts_triggered'] += 1
        self.stats['spoofed_domains'].add(domain)
        
        # Create alert message
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        
        print(f"\n{Fore.RED}{'='*70}")
        print(f"{Fore.RED}[!] ALERT: Possible DNS Spoofing Detected!")
        print(f"{Fore.RED}{'='*70}")
        print(f"{Fore.YELLOW}⏰ Timestamp:     {Style.BRIGHT}{timestamp}")
        print(f"{Fore.YELLOW}🌐 Domain:        {Style.BRIGHT}{domain}")
        print(f"{Fore.RED}⚠️  Suspicious IP: {Style.BRIGHT}{suspicious_ip}")
        print(f"{Fore.GREEN}✓  Trusted IP(s): {Style.BRIGHT}{', '.join(trusted_ips)}")
        print(f"{Fore.RED}{'='*70}\n")
        
        # Log to file
        alert_data = {
            'timestamp': timestamp,
            'domain': domain,
            'suspicious_ip': suspicious_ip,
            'trusted_ips': list(trusted_ips),
            'severity': 'HIGH'
        }
        self.logger.warning(f"DNS Spoofing Alert: {json.dumps(alert_data)}")
    
    def process_packet(self, packet):
        """
        Process captured DNS packet
        
        Args:
            packet: Scapy packet object
        """
        try:
            # Check if packet has DNS response layer
            if packet.haslayer(DNSRR):
                self.stats['packets_analyzed'] += 1
                
                # Extract DNS query information
                if packet.haslayer(DNSQR):
                    domain = packet[DNSQR].qname.decode('utf-8', errors='ignore').rstrip('.')
                    
                    # Extract IP from DNS response
                    if hasattr(packet[DNSRR], 'rdata'):
                        ip = packet[DNSRR].rdata
                        
                        # Only process if rdata is an IP address (string)
                        if isinstance(ip, str):
                            self.stats['domains_checked'].add(domain)
                            
                            if self.verbose:
                                print(f"{Fore.CYAN}[INFO] Checking: {domain} → {ip}")
                            
                            # Verify DNS response
                            self.verify_dns(domain, ip)
                        
        except Exception as e:
            if self.verbose:
                self.logger.error(f"Error processing packet: {str(e)}")
    
    def _display_statistics(self):
        """Display statistics about the detection session"""
        print(f"\n{Fore.CYAN}{'='*70}")
        print(f"{Fore.CYAN}{Style.BRIGHT}DNS SPOOFING DETECTION - SESSION STATISTICS")
        print(f"{Fore.CYAN}{'='*70}")
        print(f"{Fore.WHITE}📊 Packets Analyzed:      {Style.BRIGHT}{self.stats['packets_analyzed']}")
        print(f"{Fore.WHITE}🌐 Unique Domains:        {Style.BRIGHT}{len(self.stats['domains_checked'])}")
        print(f"{Fore.YELLOW}⚠️  Alerts Triggered:     {Style.BRIGHT}{self.stats['alerts_triggered']}")
        print(f"{Fore.RED}🚨 Spoofed Domains:       {Style.BRIGHT}{len(self.stats['spoofed_domains'])}")
        if self.stats['spoofed_domains']:
            print(f"{Fore.RED}   Affected Domains: {', '.join(list(self.stats['spoofed_domains'])[:5])}")
        print(f"{Fore.CYAN}{'='*70}\n")
    
    def _save_statistics(self):
        """Save session statistics to file"""
        try:
            stats_file = "dns_detection_stats.json"
            stats_data = {
                'session_end': datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                'packets_analyzed': self.stats['packets_analyzed'],
                'unique_domains': len(self.stats['domains_checked']),
                'alerts_triggered': self.stats['alerts_triggered'],
                'spoofed_domains': list(self.stats['spoofed_domains'])
            }
            
            with open(stats_file, 'w') as f:
                json.dump(stats_data, f, indent=4)
            
            print(f"{Fore.GREEN}✓ Statistics saved to {stats_file}")
        except Exception as e:
            self.logger.error(f"Error saving statistics: {str(e)}")
    
    def start(self, interface=None):
        """
        Start monitoring DNS traffic
        
        Args:
            interface (str): Network interface to monitor (None for default)
        """
        print(f"\n{Fore.GREEN}{'='*70}")
        print(f"{Fore.GREEN}{Style.BRIGHT}DNS SPOOFING DETECTION TOOL - STARTING")
        print(f"{Fore.GREEN}{'='*70}")
        print(f"{Fore.WHITE}🔒 Trusted DNS Servers: {', '.join(self.trusted_dns_servers)}")
        print(f"{Fore.WHITE}📝 Log File: {self.log_file}")
        print(f"{Fore.WHITE}🌐 Interface: {interface if interface else 'Default'}")
        print(f"{Fore.CYAN}🔍 Monitoring DNS traffic... (Press Ctrl+C to stop)")
        print(f"{Fore.GREEN}{'='*70}\n")
        
        self.logger.info("DNS Spoofing Detection Tool started")
        
        try:
            # Start sniffing DNS traffic
            sniff(
                filter="udp port 53",
                prn=self.process_packet,
                store=0,
                iface=interface
            )
        except PermissionError:
            print(f"\n{Fore.RED}[ERROR] Permission denied. Please run this tool with administrator/root privileges.")
            self.logger.error("Permission denied - requires admin/root privileges")
            sys.exit(1)
        except Exception as e:
            print(f"\n{Fore.RED}[ERROR] {str(e)}")
            self.logger.error(f"Error during packet capture: {str(e)}")
            sys.exit(1)


def main():
    """Main entry point for the DNS Spoofing Detection Tool"""
    print(f"{Fore.MAGENTA}{Style.BRIGHT}")
    print("╔════════════════════════════════════════════════════════════════════╗")
    print("║          DNS SPOOFING DETECTION TOOL v2.0                          ║")
    print("║          Network Security Monitoring Tool                          ║")
    print("╚════════════════════════════════════════════════════════════════════╝")
    print(Style.RESET_ALL)
    
    # Configuration
    TRUSTED_DNS = ['8.8.8.8', '1.1.1.1', '8.8.4.4']  # Google DNS, Cloudflare, Google Secondary
    LOG_FILE = "dns_spoofing_alerts.log"
    VERBOSE = True
    
    # Create and start detector
    detector = DNSSpoofingDetector(
        trusted_dns_servers=TRUSTED_DNS,
        log_file=LOG_FILE,
        verbose=VERBOSE
    )
    
    # Start monitoring
    detector.start(interface=None)


if __name__ == "__main__":
    main()
