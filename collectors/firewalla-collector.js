#!/usr/bin/env node
/**
 * Firewalla Security Data Collector
 *
 * Lightweight collector that efficiently gathers security-relevant logs
 * from Firewalla devices with minimal resource impact.
 */

const { spawn } = require('child_process');
const fs = require('fs').promises;
const path = require('path');
const zlib = require('zlib');
const { promisify } = require('util');

class FirewallaCollector {
    constructor(configPath = null) {
        this.config = null;
        this.configPath = configPath || this.findConfigFile();
        this.startTime = new Date();
    }

    /**
     * Find the appropriate configuration file
     * Priority: settings.local.json > settings.json
     */
    findConfigFile() {
        const configDir = path.join(__dirname, '..', 'config');
        const localConfig = path.join(configDir, 'settings.local.json');
        const defaultConfig = path.join(configDir, 'settings.json');

        try {
            require(localConfig);
            return localConfig;
        } catch (e) {
            return defaultConfig;
        }
    }

    /**
     * Load configuration with validation
     */
    async loadConfig() {
        try {
            const configData = await fs.readFile(this.configPath, 'utf8');
            this.config = JSON.parse(configData);

            // Validate required fields
            if (!this.config.firewalla?.host) {
                throw new Error('Firewalla host not configured');
            }

            if (!this.config.email?.from || !this.config.email?.to) {
                throw new Error('Email configuration incomplete');
            }

            console.log(`✓ Configuration loaded from: ${path.basename(this.configPath)}`);
            return this.config;

        } catch (error) {
            console.error(`❌ Config error: ${error.message}`);
            throw error;
        }
    }

    /**
     * Build efficient SSH commands for security log collection
     */
    buildCollectionCommands() {
        const timeWindow = this.config.log_collection?.time_window_hours || 24;
        const authLines = this.config.log_collection?.auth_log_lines || 100;
        const firewallLines = this.config.log_collection?.firewall_log_lines || 200;
        const scanLines = this.config.log_collection?.scan_log_lines || 100;

        return {
            // Authentication failures from SSH attempts (real source: auth.log)
            auth_failures: `sudo grep -i 'sshd.*connection\\|authentication failure\\|failed password\\|invalid user' /var/log/auth.log | tail -${authLines}`,

            // FireMain connection logs (proven source from firewalla-ip-monitor)
            firewall_blocks: `ls -t /home/pi/logs/FireMain*.log | head -1 | xargs tail -n ${firewallLines} | grep 'BroDetect: Conn:Debug'`,

            // Scan/probe detection from multiple sources
            scan_activity: `grep -i 'scan\\|probe\\|nmap' /home/pi/logs/FireRouter*.log 2>/dev/null | tail -${scanLines}; sudo dmesg | grep -E 'DROP\\|REJECT\\|blocked' | tail -10`,

            // Current network connections (comprehensive)
            suspicious_connections: `sudo netstat -tulnp | grep -E 'tcp\\|udp' | grep -E '[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+'; ss -tuln4 | grep -v '127.0.0.1'`,

            // Connection tracking for active connections
            system_alerts: `sudo cat /proc/net/nf_conntrack | grep ESTABLISHED | head -50`
        };
    }

    /**
     * Execute SSH collection with error handling and timeouts
     */
    async collectData() {
        const { host, user, port, connection_timeout, ssh_key_path } = this.config.firewalla;
        const commands = this.buildCollectionCommands();

        console.log(`📡 Connecting to ${user}@${host}:${port}...`);

        const sshArgs = [
            '-o', 'ConnectTimeout=' + connection_timeout,
            '-o', 'BatchMode=yes',
            '-o', 'StrictHostKeyChecking=no',
            '-p', port.toString()
        ];

        if (ssh_key_path && ssh_key_path !== 'default') {
            sshArgs.push('-i', ssh_key_path.replace('~', process.env.HOME));
        }

        sshArgs.push(`${user}@${host}`);

        const results = {};
        let totalDataSize = 0;

        try {
            for (const [category, command] of Object.entries(commands)) {
                console.log(`  🔍 Collecting ${category}...`);

                const startTime = Date.now();
                const result = await this.executeSSHCommand(sshArgs, command);
                const duration = Date.now() - startTime;

                if (result.success) {
                    results[category] = {
                        data: result.stdout,
                        lines: result.stdout.split('\\n').length,
                        size_bytes: result.stdout.length,
                        collection_time_ms: duration
                    };
                    totalDataSize += result.stdout.length;
                    console.log(`    ✓ ${results[category].lines} lines (${duration}ms)`);
                } else {
                    results[category] = {
                        error: result.error,
                        collection_time_ms: duration
                    };
                    console.log(`    ⚠ Failed: ${result.error}`);
                }
            }

            console.log(`📊 Total data collected: ${(totalDataSize / 1024).toFixed(1)}KB`);
            return results;

        } catch (error) {
            console.error(`❌ Collection failed: ${error.message}`);
            throw error;
        }
    }

    /**
     * Execute individual SSH command with timeout
     */
    executeSSHCommand(sshArgs, command) {
        return new Promise((resolve) => {
            const fullArgs = [...sshArgs, command];
            const ssh = spawn('ssh', fullArgs);

            let stdout = '';
            let stderr = '';

            const timeout = setTimeout(() => {
                ssh.kill('SIGKILL');
                resolve({
                    success: false,
                    error: 'Command timeout'
                });
            }, 30000); // 30 second timeout

            ssh.stdout.on('data', (data) => {
                stdout += data.toString();
            });

            ssh.stderr.on('data', (data) => {
                stderr += data.toString();
            });

            ssh.on('close', (code) => {
                clearTimeout(timeout);
                resolve({
                    success: code === 0,
                    stdout: stdout,
                    error: code !== 0 ? stderr : null
                });
            });

            ssh.on('error', (error) => {
                clearTimeout(timeout);
                resolve({
                    success: false,
                    error: error.message
                });
            });
        });
    }

    /**
     * Process and filter collected data for efficiency
     */
    async processData(rawData) {
        const processed = {
            collection_timestamp: new Date().toISOString(),
            total_runtime_ms: Date.now() - this.startTime.getTime(),
            categories: {}
        };

        for (const [category, categoryData] of Object.entries(rawData)) {
            if (categoryData.error) {
                processed.categories[category] = {
                    status: 'failed',
                    error: categoryData.error,
                    collection_time_ms: categoryData.collection_time_ms
                };
                continue;
            }

            // Process each category based on type
            const lines = categoryData.data.split('\\n').filter(line => line.trim());

            processed.categories[category] = {
                status: 'success',
                total_lines: lines.length,
                size_bytes: categoryData.size_bytes,
                collection_time_ms: categoryData.collection_time_ms,
                sample_entries: lines.slice(0, 5), // First 5 entries for debugging
                unique_ips: this.extractUniqueIPs(lines, category),
                patterns: this.detectPatterns(category, lines)
            };
        }

        return processed;
    }

    /**
     * Extract unique IP addresses from log lines with enhanced parsing for Firewalla sources
     */
    extractUniqueIPs(lines, category) {
        const ipRegex = /\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/g;
        const ips = new Set();

        lines.forEach(line => {
            // Enhanced parsing based on data source
            if (category === 'firewall_blocks') {
                // Parse FireMain BroDetect format: "192.168.86.98 50.200.93.117"
                const match = line.match(/([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
                if (match) {
                    const ip1 = match[1];
                    const ip2 = match[2];
                    // Add external IP (not private)
                    if (!this.isPrivateIP(ip1)) ips.add(ip1);
                    if (!this.isPrivateIP(ip2)) ips.add(ip2);
                }
            } else if (category === 'suspicious_connections') {
                // Parse netstat/ss output for external connections
                const matches = line.match(ipRegex);
                if (matches) {
                    matches.forEach(ip => {
                        if (!this.isPrivateIP(ip) && ip !== '0.0.0.0') {
                            ips.add(ip);
                        }
                    });
                }
            } else if (category === 'system_alerts') {
                // Parse connection tracking data for external IPs
                const matches = line.match(/dst=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/g);
                if (matches) {
                    matches.forEach(match => {
                        const ip = match.replace('dst=', '');
                        if (!this.isPrivateIP(ip) && ip !== '0.0.0.0') {
                            ips.add(ip);
                        }
                    });
                }
            } else {
                // Standard IP extraction for other categories
                const matches = line.match(ipRegex);
                if (matches) {
                    matches.forEach(ip => {
                        if (!this.isPrivateIP(ip) && ip !== '0.0.0.0') {
                            ips.add(ip);
                        }
                    });
                }
            }
        });

        return Array.from(ips);
    }

    /**
     * Detect patterns with enhanced analysis for different data sources
     */
    detectPatterns(category, lines) {
        const patterns = {
            repeated_attempts: {},
            time_distribution: {},
            common_targets: {}
        };

        // Enhanced pattern detection based on category
        lines.forEach(line => {
            if (category === 'firewall_blocks') {
                // Parse FireMain connection data
                const match = line.match(/([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)\s+([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
                if (match) {
                    const ip1 = match[1];
                    const ip2 = match[2];
                    const externalIP = this.isPrivateIP(ip1) ? ip2 : ip1;
                    if (!this.isPrivateIP(externalIP)) {
                        patterns.repeated_attempts[externalIP] = (patterns.repeated_attempts[externalIP] || 0) + 1;
                    }
                }
            } else if (category === 'system_alerts') {
                // Parse connection tracking data for patterns
                const matches = line.match(/dst=([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/g);
                if (matches) {
                    matches.forEach(match => {
                        const ip = match.replace('dst=', '');
                        if (!this.isPrivateIP(ip) && ip !== '0.0.0.0') {
                            patterns.repeated_attempts[ip] = (patterns.repeated_attempts[ip] || 0) + 1;
                        }
                    });
                }
            } else if (category === 'auth_failures') {
                // Parse SSH authentication attempts
                const ipMatch = line.match(/from ([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)/);
                if (ipMatch) {
                    const ip = ipMatch[1];
                    if (!this.isPrivateIP(ip)) {
                        patterns.repeated_attempts[ip] = (patterns.repeated_attempts[ip] || 0) + 1;
                    }
                }
            } else {
                // Standard pattern detection
                const ipMatch = line.match(/\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b/);
                if (ipMatch) {
                    const ip = ipMatch[0];
                    if (!this.isPrivateIP(ip)) {
                        patterns.repeated_attempts[ip] = (patterns.repeated_attempts[ip] || 0) + 1;
                    }
                }
            }
        });

        return patterns;
    }

    /**
     * Check if IP is private/local
     */
    isPrivateIP(ip) {
        const parts = ip.split('.').map(Number);
        return (parts[0] === 10) ||
               (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) ||
               (parts[0] === 192 && parts[1] === 168) ||
               (parts[0] === 127);
    }

    /**
     * Save processed data to temp file for analysis
     */
    async saveData(processedData) {
        const outputDir = path.join(__dirname, '..', 'data');
        await fs.mkdir(outputDir, { recursive: true });

        const timestamp = new Date().toISOString().split('T')[0];
        const filename = `security-data-${timestamp}.json`;
        const filepath = path.join(outputDir, filename);

        await fs.writeFile(filepath, JSON.stringify(processedData, null, 2));
        console.log(`💾 Data saved: ${filename}`);

        return filepath;
    }

    /**
     * Main collection workflow
     */
    async run() {
        try {
            console.log('🚀 Starting Firewalla security data collection...');

            await this.loadConfig();
            const rawData = await this.collectData();
            const processedData = await this.processData(rawData);
            const savedPath = await this.saveData(processedData);

            console.log(`✅ Collection completed in ${processedData.total_runtime_ms}ms`);
            console.log(`📁 Data file: ${savedPath}`);

            return {
                success: true,
                data_file: savedPath,
                summary: {
                    runtime_ms: processedData.total_runtime_ms,
                    categories: Object.keys(processedData.categories).length,
                    total_ips: new Set(
                        Object.values(processedData.categories)
                            .filter(cat => cat.unique_ips)
                            .flatMap(cat => cat.unique_ips)
                    ).size
                }
            };

        } catch (error) {
            console.error(`❌ Collection failed: ${error.message}`);
            return {
                success: false,
                error: error.message
            };
        }
    }
}

// Allow running as standalone script
if (require.main === module) {
    const collector = new FirewallaCollector();
    collector.run().then(result => {
        process.exit(result.success ? 0 : 1);
    });
}

module.exports = FirewallaCollector;