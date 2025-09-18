#!/usr/bin/env node
/**
 * Intelligent Threat Filtering System
 *
 * Smart classification and filtering of IP addresses to focus on real threats
 * while avoiding wasteful analysis of legitimate traffic.
 */

const fs = require('fs').promises;
const path = require('path');
const dns = require('dns').promises;

class ThreatFilter {
    constructor(configPath = null) {
        this.config = null;
        this.cache = null;
        this.configPath = configPath || this.findConfigFile();
    }

    /**
     * Find configuration file (prioritize local config)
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
     * Load configuration and cache
     */
    async initialize() {
        try {
            // Load main config
            const configData = await fs.readFile(this.configPath, 'utf8');
            this.config = JSON.parse(configData);

            // Load cache
            const cacheFile = path.join(__dirname, '..', 'config', 'cache.json');
            try {
                const cacheData = await fs.readFile(cacheFile, 'utf8');
                this.cache = JSON.parse(cacheData);
            } catch (e) {
                console.log('⚠ Cache file not found, initializing new cache');
                this.cache = this.initializeCache();
            }

            console.log('✓ Threat filter initialized');
            return true;

        } catch (error) {
            console.error(`❌ Filter initialization failed: ${error.message}`);
            throw error;
        }
    }

    /**
     * Initialize empty cache structure
     */
    initializeCache() {
        return {
            threat_cache: {
                priority_ips: {},     // 7-day cache for suspicious IPs
                cloud_ips: {},        // 30-day cache for cloud providers
                whitelist_ips: {}     // Permanent whitelist
            },
            baseline_data: {
                normal_connection_count: 0,
                typical_auth_attempts: 0,
                common_source_countries: [],
                last_updated: null
            },
            statistics: {
                total_scans: 0,
                cache_hits: 0,
                cache_misses: 0,
                last_cleanup: null
            }
        };
    }

    /**
     * Check if IP is in permanent whitelist (DNS servers, major cloud providers)
     */
    isWhitelisted(ip) {
        // Check DNS servers
        if (this.config.ip_classification?.whitelist_dns?.includes(ip)) {
            return { whitelisted: true, reason: 'public_dns', confidence: 1.0 };
        }

        // Check private/local ranges
        if (this.isPrivateIP(ip)) {
            return { whitelisted: true, reason: 'private_range', confidence: 1.0 };
        }

        // Check cached whitelist
        if (this.cache.threat_cache.whitelist_ips[ip]) {
            const entry = this.cache.threat_cache.whitelist_ips[ip];
            return { whitelisted: true, reason: entry.reason, confidence: entry.confidence };
        }

        return { whitelisted: false };
    }

    /**
     * Check if IP is in private/local range
     */
    isPrivateIP(ip) {
        const parts = ip.split('.').map(Number);

        // 10.0.0.0/8
        if (parts[0] === 10) return true;

        // 172.16.0.0/12
        if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;

        // 192.168.0.0/16
        if (parts[0] === 192 && parts[1] === 168) return true;

        // 127.0.0.0/8 (localhost)
        if (parts[0] === 127) return true;

        return false;
    }

    /**
     * Classify IP threat level and priority
     */
    async classifyIP(ip, context = {}) {
        // First check whitelist
        const whitelistResult = this.isWhitelisted(ip);
        if (whitelistResult.whitelisted) {
            return {
                ip: ip,
                classification: 'whitelist',
                priority: 'skip',
                reason: whitelistResult.reason,
                confidence: whitelistResult.confidence,
                should_scan: false,
                cache_duration_days: 365 // Permanent
            };
        }

        // Check priority cache (suspicious IPs)
        if (this.cache.threat_cache.priority_ips[ip]) {
            const entry = this.cache.threat_cache.priority_ips[ip];
            const age_days = (Date.now() - new Date(entry.timestamp)) / (1000 * 60 * 60 * 24);

            if (age_days < 7) { // 7-day cache for priority IPs
                return {
                    ip: ip,
                    classification: entry.classification,
                    priority: entry.priority,
                    reason: entry.reason,
                    confidence: entry.confidence,
                    should_scan: false,
                    cached: true,
                    age_days: Math.round(age_days * 10) / 10,
                    analysis: entry.analysis || null // Include cached analysis data
                };
            }
        }

        // Check cloud provider cache
        if (this.cache.threat_cache.cloud_ips[ip]) {
            const entry = this.cache.threat_cache.cloud_ips[ip];
            const age_days = (Date.now() - new Date(entry.timestamp)) / (1000 * 60 * 60 * 24);

            if (age_days < 30) { // 30-day cache for cloud providers
                return {
                    ip: ip,
                    classification: entry.classification,
                    priority: entry.priority,
                    reason: entry.reason,
                    confidence: entry.confidence,
                    should_scan: false,
                    cached: true,
                    age_days: Math.round(age_days * 10) / 10,
                    analysis: entry.analysis || null // Include cached analysis data
                };
            }
        }

        // New IP - needs classification
        return await this.performThreatAnalysis(ip, context);
    }

    /**
     * Perform threat analysis on unknown IP
     */
    async performThreatAnalysis(ip, context) {
        try {
            console.log(`🔍 Performing comprehensive analysis on ${ip}`);

            const analysis = {
                ip: ip,
                context: context,
                timestamp: new Date().toISOString(),
                dns: await this.performDNSLookup(ip),
                whois: await this.performWHOISLookup(ip),
                geolocation: await this.performGeolocation(ip),
                reputation: await this.checkThreatAPIs(ip)
            };

            console.log(`📊 Analysis complete for ${ip}: ${analysis.dns.hostname || 'No hostname'} from ${analysis.geolocation.country || 'Unknown'}`);

            const hostname = analysis.dns.hostname;

            // Classify based on available information
            if (!hostname) {
                // No reverse DNS - high priority scan
                return {
                    ip: ip,
                    classification: 'unknown',
                    priority: 'high',
                    reason: 'no_reverse_dns',
                    confidence: 0.8,
                    should_scan: true,
                    cache_duration_days: 7,
                    analysis: analysis
                };
            }

            // Check if hostname indicates cloud provider
            if (this.isCloudProvider(hostname)) {
                return {
                    ip: ip,
                    classification: 'cloud_provider',
                    priority: 'low',
                    reason: 'cloud_hostname',
                    confidence: 0.9,
                    should_scan: false, // Skip cloud providers unless specific context
                    cache_duration_days: 30,
                    analysis: analysis
                };
            }

            // Check context clues for threat indicators
            const contextRisk = this.assessContextRisk(context);
            if (contextRisk.high_risk) {
                return {
                    ip: ip,
                    classification: 'suspicious',
                    priority: 'high',
                    reason: contextRisk.reason,
                    confidence: contextRisk.confidence,
                    should_scan: true,
                    cache_duration_days: 7,
                    analysis: analysis
                };
            }

            // Default: unknown but not immediately suspicious
            return {
                ip: ip,
                classification: 'unknown',
                priority: 'medium',
                reason: 'needs_analysis',
                confidence: 0.5,
                should_scan: true,
                cache_duration_days: 7,
                analysis: analysis
            };

        } catch (error) {
            console.error(`Analysis error for ${ip}: ${error.message}`);
            return {
                ip: ip,
                classification: 'error',
                priority: 'low',
                reason: 'analysis_failed',
                confidence: 0.0,
                should_scan: false,
                error: error.message
            };
        }
    }

    /**
     * Check if hostname indicates major cloud provider
     */
    isCloudProvider(hostname) {
        const cloudPatterns = this.config.ip_classification?.whitelist_domains || [];
        return cloudPatterns.some(pattern => {
            if (pattern.startsWith('*')) {
                return hostname.endsWith(pattern.substring(1));
            }
            return hostname.includes(pattern);
        });
    }

    /**
     * Assess threat risk based on context (log source, activity type)
     */
    assessContextRisk(context) {
        let riskScore = 0;
        let reasons = [];

        // Authentication failure context
        if (context.source === 'auth_failures') {
            riskScore += 0.7;
            reasons.push('authentication_failure');
        }

        // Port scan context
        if (context.source === 'scan_activity') {
            riskScore += 0.8;
            reasons.push('port_scanning');
        }

        // Firewall block context
        if (context.source === 'firewall_blocks') {
            riskScore += 0.6;
            reasons.push('firewall_blocked');
        }

        // Multiple failed attempts
        if (context.attempt_count > 5) {
            riskScore += 0.3;
            reasons.push('multiple_attempts');
        }

        // Time-based risk (attacks often happen at night)
        const hour = new Date().getHours();
        if (hour < 6 || hour > 22) {
            riskScore += 0.1;
            reasons.push('unusual_hours');
        }

        return {
            high_risk: riskScore >= 0.7,
            risk_score: riskScore,
            confidence: Math.min(riskScore, 1.0),
            reason: reasons.join(', ')
        };
    }

    /**
     * Process a batch of IPs and return filtered results
     */
    async filterIPBatch(ips, context = {}) {
        console.log(`🔍 Analyzing ${ips.length} unique IPs...`);

        const results = {
            should_scan: [],
            whitelisted: [],
            cached: [],
            errors: [],
            summary: {
                total_ips: ips.length,
                scan_required: 0,
                cache_hits: 0,
                whitelist_hits: 0,
                errors: 0
            }
        };

        for (const ip of ips) {
            try {
                const classification = await this.classifyIP(ip, context);

                if (classification.should_scan) {
                    results.should_scan.push(classification);
                    results.summary.scan_required++;
                } else if (classification.classification === 'whitelist') {
                    results.whitelisted.push(classification);
                    results.summary.whitelist_hits++;
                } else if (classification.cached) {
                    results.cached.push(classification);
                    results.summary.cache_hits++;
                }

                // Update cache
                await this.updateCache(classification);

            } catch (error) {
                results.errors.push({ ip, error: error.message });
                results.summary.errors++;
            }
        }

        console.log(`📊 Filter results: ${results.summary.scan_required} to scan, ${results.summary.cache_hits} cached, ${results.summary.whitelist_hits} whitelisted`);
        return results;
    }

    /**
     * Update cache with classification results
     */
    async updateCache(classification) {
        if (classification.classification === 'whitelist') {
            this.cache.threat_cache.whitelist_ips[classification.ip] = {
                reason: classification.reason,
                confidence: classification.confidence,
                timestamp: new Date().toISOString()
            };
        } else if (classification.priority === 'high' || classification.priority === 'medium') {
            this.cache.threat_cache.priority_ips[classification.ip] = {
                classification: classification.classification,
                priority: classification.priority,
                reason: classification.reason,
                confidence: classification.confidence,
                timestamp: new Date().toISOString(),
                analysis: classification.analysis // Include threat intelligence data
            };
        } else if (classification.classification === 'cloud_provider') {
            this.cache.threat_cache.cloud_ips[classification.ip] = {
                classification: classification.classification,
                priority: classification.priority,
                reason: classification.reason,
                confidence: classification.confidence,
                timestamp: new Date().toISOString()
            };
        }

        // Update statistics
        this.cache.statistics.total_scans++;
        if (classification.cached) {
            this.cache.statistics.cache_hits++;
        } else {
            this.cache.statistics.cache_misses++;
        }
    }

    /**
     * Save updated cache to disk
     */
    async saveCache() {
        try {
            const cacheFile = path.join(__dirname, '..', 'config', 'cache.json');
            await fs.writeFile(cacheFile, JSON.stringify(this.cache, null, 2));
            console.log('💾 Cache updated');
        } catch (error) {
            console.error(`❌ Cache save failed: ${error.message}`);
        }
    }

    /**
     * Clean up expired cache entries
     */
    async cleanupCache() {
        const now = Date.now();
        let cleaned = 0;

        // Clean priority cache (7 days)
        for (const [ip, entry] of Object.entries(this.cache.threat_cache.priority_ips)) {
            const age = (now - new Date(entry.timestamp)) / (1000 * 60 * 60 * 24);
            if (age > 7) {
                delete this.cache.threat_cache.priority_ips[ip];
                cleaned++;
            }
        }

        // Clean cloud cache (30 days)
        for (const [ip, entry] of Object.entries(this.cache.threat_cache.cloud_ips)) {
            const age = (now - new Date(entry.timestamp)) / (1000 * 60 * 60 * 24);
            if (age > 30) {
                delete this.cache.threat_cache.cloud_ips[ip];
                cleaned++;
            }
        }

        this.cache.statistics.last_cleanup = new Date().toISOString();

        if (cleaned > 0) {
            console.log(`🧹 Cleaned ${cleaned} expired cache entries`);
            await this.saveCache();
        }

        return cleaned;
    }

    /**
     * Perform comprehensive DNS lookup
     */
    async performDNSLookup(ip) {
        const dns_info = {
            hostname: null,
            reverse_dns: false,
            ptr_records: [],
            forward_lookup_matches: false
        };

        try {
            // Reverse DNS lookup
            const hostnames = await dns.reverse(ip);
            dns_info.hostname = hostnames[0];
            dns_info.reverse_dns = true;
            dns_info.ptr_records = hostnames;

            // Forward lookup verification
            try {
                const forward = await dns.resolve4(dns_info.hostname);
                dns_info.forward_lookup_matches = forward.includes(ip);
            } catch (e) {
                dns_info.forward_lookup_matches = false;
            }

        } catch (e) {
            dns_info.reverse_dns = false;
        }

        return dns_info;
    }

    /**
     * Perform WHOIS lookup for IP intelligence
     */
    async performWHOISLookup(ip) {
        const whois_info = {
            org: null,
            country: null,
            network: null,
            asn: null,
            description: null,
            raw_available: false
        };

        try {
            // Use whois command via child process
            const { spawn } = require('child_process');
            const whoisData = await new Promise((resolve, reject) => {
                const whois = spawn('whois', [ip]);
                let output = '';
                let error = '';

                whois.stdout.on('data', (data) => {
                    output += data.toString();
                });

                whois.stderr.on('data', (data) => {
                    error += data.toString();
                });

                whois.on('close', (code) => {
                    if (code === 0) {
                        resolve(output);
                    } else {
                        reject(new Error(error || 'WHOIS lookup failed'));
                    }
                });

                // Timeout after 10 seconds
                setTimeout(() => {
                    whois.kill();
                    reject(new Error('WHOIS timeout'));
                }, 10000);
            });

            // Parse WHOIS data
            whois_info.raw_available = true;
            const lines = whoisData.split('\n');

            for (const line of lines) {
                const lower = line.toLowerCase();
                if (lower.includes('organization:') || lower.includes('orgname:')) {
                    whois_info.org = line.split(':')[1]?.trim();
                } else if (lower.includes('country:')) {
                    whois_info.country = line.split(':')[1]?.trim();
                } else if (lower.includes('netname:') || lower.includes('netblock:')) {
                    whois_info.network = line.split(':')[1]?.trim();
                } else if (lower.includes('asn:') || lower.includes('originas:')) {
                    whois_info.asn = line.split(':')[1]?.trim();
                } else if (lower.includes('descr:')) {
                    whois_info.description = line.split(':')[1]?.trim();
                }
            }

        } catch (e) {
            // WHOIS failed - not critical
            whois_info.error = e.message;
        }

        return whois_info;
    }

    /**
     * Perform basic geolocation lookup
     */
    async performGeolocation(ip) {
        const geo_info = {
            country: null,
            city: null,
            latitude: null,
            longitude: null,
            isp: null,
            method: 'local_lookup'
        };

        // Simple geolocation based on known IP ranges (basic implementation)
        // For production, you might want to use a proper geolocation API
        const firstOctet = parseInt(ip.split('.')[0]);

        // Basic heuristics for common ranges
        if (firstOctet >= 1 && firstOctet <= 126) {
            geo_info.country = 'Various (Class A)';
        } else if (firstOctet >= 128 && firstOctet <= 191) {
            geo_info.country = 'Various (Class B)';
        } else if (firstOctet >= 192 && firstOctet <= 223) {
            geo_info.country = 'Various (Class C)';
        }

        return geo_info;
    }

    /**
     * Check threat reputation APIs
     */
    async checkThreatAPIs(ip) {
        const reputation_info = {
            checked: false,
            threat_score: 0,
            categories: [],
            sources: [],
            malicious: false,
            details: {}
        };

        // For now, we'll implement basic checks
        // You can enhance this with actual API calls to VirusTotal, AbuseIPDB, etc.

        try {
            // Placeholder for threat API integration
            // This would typically call external APIs with your API keys
            reputation_info.checked = true;
            reputation_info.sources.push('local_analysis');

            // Basic heuristics
            if (!ip.match(/^(10\\.|192\\.168\\.|172\\.(1[6-9]|2[0-9]|3[0-1])\\.|127\\.)/)) {
                reputation_info.categories.push('external_ip');
            }

        } catch (e) {
            reputation_info.error = e.message;
        }

        return reputation_info;
    }
}

// Allow running as standalone script for testing
if (require.main === module) {
    const filter = new ThreatFilter();

    (async () => {
        await filter.initialize();

        // Test with some sample IPs
        const testIPs = ['8.8.8.8', '192.168.1.1', '185.220.100.252', '104.28.0.1'];
        const results = await filter.filterIPBatch(testIPs);

        console.log('\\n📋 Test Results:');
        console.log(JSON.stringify(results, null, 2));

        await filter.saveCache();
    })();
}

module.exports = ThreatFilter;