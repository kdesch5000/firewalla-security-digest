#!/usr/bin/env node
/**
 * Claude AI Security Analyzer
 *
 * Integrates with Claude Code to provide intelligent security assessment
 * and actionable recommendations based on threat data.
 */

const fs = require('fs').promises;
const path = require('path');
const { spawn } = require('child_process');

class ClaudeAnalyzer {
    constructor(configPath = null) {
        this.config = null;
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
     * Load configuration
     */
    async initialize() {
        try {
            const configData = await fs.readFile(this.configPath, 'utf8');
            this.config = JSON.parse(configData);
            console.log('✓ Claude analyzer initialized');
            return true;
        } catch (error) {
            console.error(`❌ Claude analyzer initialization failed: ${error.message}`);
            throw error;
        }
    }

    /**
     * Prepare threat summary for Claude analysis
     */
    prepareThreatSummary(securityData, filteredIPs) {
        const summary = {
            // Time window information
            analysis_period: '24 hours',
            timestamp: new Date().toISOString(),

            // Basic metrics
            total_unique_ips: filteredIPs.should_scan?.length || 0,
            total_events: 0,

            // Threat categories
            auth_failures: 0,
            port_scans: 0,
            firewall_blocks: 0,
            suspicious_connections: 0,

            // Top threats
            top_threat_ips: [],
            threat_countries: [],

            // Pattern analysis
            attack_patterns: [],
            time_distribution: {},

            // Context for Claude
            baseline_info: this.getBaselineContext(),
            severity_indicators: []
        };

        // Process security data categories
        if (securityData.categories) {
            for (const [category, data] of Object.entries(securityData.categories)) {
                if (data.status !== 'success') continue;

                summary.total_events += data.total_lines || 0;

                switch (category) {
                    case 'auth_failures':
                        summary.auth_failures = data.total_lines || 0;
                        break;
                    case 'scan_activity':
                        summary.port_scans = data.total_lines || 0;
                        break;
                    case 'firewall_blocks':
                        summary.firewall_blocks = data.total_lines || 0;
                        break;
                    case 'suspicious_connections':
                        summary.suspicious_connections = data.total_lines || 0;
                        break;
                    case 'system_alerts':
                        // Count system alerts as blocked connections since it shows active tracking
                        summary.firewall_blocks += data.total_lines || 0;
                        // Also count unique IPs as suspicious connections
                        if (data.unique_ips && data.unique_ips.length > 0) {
                            summary.suspicious_connections += data.unique_ips.length;
                        }
                        break;
                }

                // Extract top IPs from each category
                if (data.patterns && data.patterns.repeated_attempts) {
                    for (const [ip, count] of Object.entries(data.patterns.repeated_attempts)) {
                        const existingThreat = summary.top_threat_ips.find(t => t.ip === ip);
                        if (existingThreat) {
                            existingThreat.attempts += count;
                            existingThreat.categories.push(category);
                        } else if (count > 1) { // Only include IPs with multiple attempts
                            summary.top_threat_ips.push({
                                ip: ip,
                                attempts: count,
                                categories: [category],
                                risk_score: this.calculateRiskScore(ip, count, category)
                            });
                        }
                    }
                }

                // For system_alerts, include all unique external IPs as potential threats
                if (category === 'system_alerts' && data.unique_ips) {
                    for (const ip of data.unique_ips) {
                        if (!this.isPrivateIP(ip)) {
                            const existingThreat = summary.top_threat_ips.find(t => t.ip === ip);
                            if (existingThreat) {
                                existingThreat.attempts += 1;
                                if (!existingThreat.categories.includes(category)) {
                                    existingThreat.categories.push(category);
                                }
                            } else {
                                summary.top_threat_ips.push({
                                    ip: ip,
                                    attempts: 1,
                                    categories: [category],
                                    risk_score: this.calculateRiskScore(ip, 1, category)
                                });
                            }
                        }
                    }
                }
            }
        }

        // Sort and limit top threats
        summary.top_threat_ips.sort((a, b) => b.risk_score - a.risk_score);
        summary.top_threat_ips = summary.top_threat_ips.slice(0, 10);

        // Add severity indicators
        summary.severity_indicators = this.calculateSeverityIndicators(summary);

        return summary;
    }

    /**
     * Calculate risk score for an IP
     */
    calculateRiskScore(ip, attempts, category) {
        let score = attempts * 10; // Base score

        // Category multipliers
        const categoryWeights = {
            'auth_failures': 3.0,      // SSH brute force is high risk
            'scan_activity': 2.5,      // Port scanning is concerning
            'firewall_blocks': 2.0,    // Blocked connections
            'suspicious_connections': 1.5,
            'system_alerts': 1.2       // Active connections (lower risk but noteworthy)
        };

        score *= (categoryWeights[category] || 1.0);

        // Private IP penalty (less concerning than external)
        if (this.isPrivateIP(ip)) {
            score *= 0.3;
        }

        return Math.round(score);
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
     * Get baseline context for analysis
     */
    getBaselineContext() {
        return {
            normal_auth_attempts: "Typically 0-2 failed attempts per day from legitimate sources",
            expected_traffic: "Home network with ~5-10 devices, light server usage",
            known_services: "SSH (port 22), web services, occasional VPN connections",
            risk_tolerance: "Low - home network, prioritize security over convenience"
        };
    }

    /**
     * Calculate severity indicators for quick assessment
     */
    calculateSeverityIndicators(summary) {
        const indicators = [];

        // High authentication failure rate
        if (summary.auth_failures > 10) {
            indicators.push({
                type: 'critical',
                message: `${summary.auth_failures} authentication failures detected`,
                severity: 'high'
            });
        }

        // Active port scanning
        if (summary.port_scans > 5) {
            indicators.push({
                type: 'warning',
                message: `${summary.port_scans} port scan attempts detected`,
                severity: 'medium'
            });
        }

        // Multiple high-risk IPs
        const highRiskIPs = summary.top_threat_ips.filter(t => t.risk_score > 100);
        if (highRiskIPs.length > 3) {
            indicators.push({
                type: 'critical',
                message: `${highRiskIPs.length} high-risk IPs with coordinated activity`,
                severity: 'high'
            });
        }

        // Unusual activity volume
        if (summary.total_events > 100) {
            indicators.push({
                type: 'info',
                message: `High security event volume: ${summary.total_events} events`,
                severity: 'low'
            });
        }

        return indicators;
    }

    /**
     * Generate Claude Code analysis prompt
     */
    buildAnalysisPrompt(threatSummary) {
        const prompt = `Analyze this 24-hour network security summary for a home/small business network:

THREAT SUMMARY:
• ${threatSummary.auth_failures} authentication failures
• ${threatSummary.port_scans} port scan attempts
• ${threatSummary.firewall_blocks} blocked connections
• ${threatSummary.total_unique_ips} unique suspicious IPs
• ${threatSummary.total_events} total security events

TOP THREATS:
${threatSummary.top_threat_ips.slice(0, 5).map(t =>
    `• ${t.ip}: ${t.attempts} attempts (${t.categories.join(', ')}) - Risk: ${t.risk_score}`
).join('\\n')}

SEVERITY INDICATORS:
${threatSummary.severity_indicators.map(i => `• ${i.type.toUpperCase()}: ${i.message}`).join('\\n')}

BASELINE CONTEXT:
This is a ${threatSummary.baseline_info.risk_tolerance.toLowerCase()} risk tolerance environment. ${threatSummary.baseline_info.normal_auth_attempts}

ANALYSIS REQUEST:
1. Overall Risk Level (1-5): Assess the threat level
2. Primary Concerns: What are the top 2-3 security issues?
3. Immediate Actions: What should be done today?
4. Preventive Measures: What can prevent future attacks?
5. One-sentence Assessment: Executive summary for mobile reading

Please provide a concise, actionable analysis focusing on practical security recommendations for a home network administrator.`;

        return prompt;
    }

    /**
     * Execute Claude Code analysis via CLI
     */
    async executeClaudeAnalysis(prompt) {
        return new Promise((resolve, reject) => {
            console.log('🤖 Requesting Claude AI security analysis...');

            const claudeProcess = spawn('claude', ['--print', '--model', 'opus'], {
                stdio: ['pipe', 'pipe', 'pipe']
            });

            let stdout = '';
            let stderr = '';

            claudeProcess.stdin.write(prompt);
            claudeProcess.stdin.end();

            claudeProcess.stdout.on('data', (data) => {
                stdout += data.toString();
            });

            claudeProcess.stderr.on('data', (data) => {
                stderr += data.toString();
            });

            const timeout = setTimeout(() => {
                claudeProcess.kill('SIGKILL');
                reject(new Error('Claude analysis timeout (60 seconds)'));
            }, 60000); // 60 second timeout

            claudeProcess.on('close', (code) => {
                clearTimeout(timeout);

                if (code === 0) {
                    resolve({
                        success: true,
                        analysis: stdout,
                        tokens_used: this.estimateTokens(prompt + stdout)
                    });
                } else {
                    reject(new Error(`Claude process failed with code ${code}: ${stderr}`));
                }
            });

            claudeProcess.on('error', (error) => {
                clearTimeout(timeout);
                reject(new Error(`Failed to start Claude: ${error.message}`));
            });
        });
    }

    /**
     * Estimate token usage for cost tracking
     */
    estimateTokens(text) {
        // Rough estimation: ~4 characters per token
        return Math.ceil(text.length / 4);
    }

    /**
     * Parse Claude's response into structured data
     */
    parseClaudeResponse(response) {
        const parsed = {
            raw_response: response,
            risk_level: 0,
            risk_label: 'Unknown',
            primary_concerns: [],
            immediate_actions: [],
            preventive_measures: [],
            executive_summary: '',
            confidence: 0.5
        };

        try {
            // Extract risk level (1-5)
            const riskMatch = response.match(/Risk Level.*?(\d)/i);
            if (riskMatch) {
                parsed.risk_level = parseInt(riskMatch[1]);
                parsed.risk_label = this.getRiskLabel(parsed.risk_level);
            }

            // Extract sections
            const sections = {
                'Primary Concerns': 'primary_concerns',
                'Immediate Actions': 'immediate_actions',
                'Preventive Measures': 'preventive_measures'
            };

            for (const [header, key] of Object.entries(sections)) {
                const regex = new RegExp(`${header}:?([\\s\\S]*?)(?=\\n\\n|\\n[A-Z]|$)`, 'i');
                const match = response.match(regex);
                if (match) {
                    const items = match[1]
                        .split('\\n')
                        .map(line => line.replace(/^[•\\-\\*\\d\\.\\s]*/, '').trim())
                        .filter(line => line.length > 0);
                    parsed[key] = items;
                }
            }

            // Extract executive summary
            const summaryMatch = response.match(/One-sentence Assessment:?\\s*([^\\n]+)/i);
            if (summaryMatch) {
                parsed.executive_summary = summaryMatch[1].trim();
            }

            // Estimate confidence based on response completeness
            let completeness = 0;
            if (parsed.risk_level > 0) completeness += 0.3;
            if (parsed.primary_concerns.length > 0) completeness += 0.3;
            if (parsed.immediate_actions.length > 0) completeness += 0.4;
            parsed.confidence = Math.min(completeness, 1.0);

        } catch (error) {
            console.warn(`⚠ Response parsing error: ${error.message}`);
        }

        return parsed;
    }

    /**
     * Convert numeric risk level to label
     */
    getRiskLabel(level) {
        const labels = {
            1: 'Low',
            2: 'Low-Medium',
            3: 'Medium',
            4: 'High',
            5: 'Critical'
        };
        return labels[level] || 'Unknown';
    }

    /**
     * Main analysis workflow
     */
    async analyzeSecurityData(securityData, filteredIPs) {
        try {
            console.log('🧠 Starting AI security analysis...');

            // Prepare threat summary
            const threatSummary = this.prepareThreatSummary(securityData, filteredIPs);
            console.log(`📊 Prepared summary: ${threatSummary.total_events} events, ${threatSummary.total_unique_ips} suspicious IPs`);

            // Build analysis prompt
            const prompt = this.buildAnalysisPrompt(threatSummary);

            // Get Claude's analysis
            const claudeResult = await this.executeClaudeAnalysis(prompt);

            if (!claudeResult.success) {
                throw new Error('Claude analysis failed');
            }

            // Parse response
            const parsedAnalysis = this.parseClaudeResponse(claudeResult.analysis);

            // Combine with raw data
            const finalAnalysis = {
                threat_summary: threatSummary,
                ai_analysis: parsedAnalysis,
                metadata: {
                    analysis_timestamp: new Date().toISOString(),
                    tokens_used: claudeResult.tokens_used,
                    confidence: parsedAnalysis.confidence,
                    analysis_version: '1.0.0'
                }
            };

            console.log(`✅ Analysis complete - Risk Level: ${parsedAnalysis.risk_level}/5 (${parsedAnalysis.risk_label})`);
            console.log(`💡 ${parsedAnalysis.primary_concerns.length} concerns, ${parsedAnalysis.immediate_actions.length} actions identified`);

            return finalAnalysis;

        } catch (error) {
            console.error(`❌ Analysis failed: ${error.message}`);

            // Return fallback analysis
            return this.generateFallbackAnalysis(securityData, filteredIPs, error);
        }
    }

    /**
     * Generate basic analysis when Claude is unavailable
     */
    generateFallbackAnalysis(securityData, filteredIPs, originalError) {
        const threatSummary = this.prepareThreatSummary(securityData, filteredIPs);

        // Basic heuristic analysis
        let riskLevel = 1;
        const concerns = [];
        const actions = [];

        if (threatSummary.auth_failures > 10) {
            riskLevel = Math.max(riskLevel, 4);
            concerns.push('High volume of authentication failures detected');
            actions.push('Review SSH access logs and consider IP blocking');
        }

        if (threatSummary.port_scans > 5) {
            riskLevel = Math.max(riskLevel, 3);
            concerns.push('Active port scanning attempts detected');
            actions.push('Monitor firewall rules and consider rate limiting');
        }

        if (threatSummary.top_threat_ips.length > 5) {
            riskLevel = Math.max(riskLevel, 3);
            concerns.push('Multiple suspicious IP addresses active');
            actions.push('Consider implementing IP reputation filtering');
        }

        return {
            threat_summary: threatSummary,
            ai_analysis: {
                risk_level: riskLevel,
                risk_label: this.getRiskLabel(riskLevel),
                primary_concerns: concerns,
                immediate_actions: actions,
                executive_summary: `${threatSummary.total_events} security events detected with risk level ${riskLevel}/5`,
                confidence: 0.3,
                fallback: true
            },
            metadata: {
                analysis_timestamp: new Date().toISOString(),
                fallback_reason: originalError.message,
                analysis_version: '1.0.0-fallback'
            }
        };
    }
}

// Allow running as standalone script for testing
if (require.main === module) {
    const analyzer = new ClaudeAnalyzer();

    (async () => {
        await analyzer.initialize();

        // Test with mock data
        const mockSecurityData = {
            categories: {
                auth_failures: { status: 'success', total_lines: 15 },
                scan_activity: { status: 'success', total_lines: 8 },
                firewall_blocks: { status: 'success', total_lines: 23 }
            }
        };

        const mockFilteredIPs = {
            should_scan: ['192.168.1.100', '203.0.113.1', '198.51.100.2']
        };

        const result = await analyzer.analyzeSecurityData(mockSecurityData, mockFilteredIPs);
        console.log('\\n📋 Analysis Result:');
        console.log(JSON.stringify(result, null, 2));
    })();
}

module.exports = ClaudeAnalyzer;