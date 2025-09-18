#!/usr/bin/env node
/**
 * Firewalla Security Digest - Main Orchestrator
 *
 * Coordinates the entire daily security analysis workflow:
 * 1. Collect security data from Firewalla
 * 2. Filter and classify threats intelligently
 * 3. Generate AI-powered security analysis
 * 4. Create mobile-optimized email report
 * 5. Deliver via SMTP
 */

const fs = require('fs').promises;
const path = require('path');
const nodemailer = require('nodemailer');

// Import our components
const FirewallaCollector = require('./collectors/firewalla-collector');
const ThreatFilter = require('./analysis/threat-filter');
const ClaudeAnalyzer = require('./analysis/claude-analyzer');

class SecurityDigest {
    constructor(configPath = null) {
        this.config = null;
        this.configPath = configPath;
        this.startTime = new Date();
        this.results = {
            success: false,
            stages: {},
            errors: [],
            metadata: {}
        };
    }

    /**
     * Initialize the security digest system
     */
    async initialize() {
        try {
            console.log('🚀 Initializing Firewalla Security Digest...');
            console.log(`📅 Analysis Date: ${this.startTime.toLocaleDateString()}`);
            console.log(`🕒 Start Time: ${this.startTime.toLocaleTimeString()}\n`);

            // Initialize components
            this.collector = new FirewallaCollector(this.configPath);
            this.threatFilter = new ThreatFilter(this.configPath);
            this.claudeAnalyzer = new ClaudeAnalyzer(this.configPath);

            // Load configuration from collector (it handles local vs default)
            await this.collector.loadConfig();
            this.config = this.collector.config;

            // Initialize other components
            await this.threatFilter.initialize();
            await this.claudeAnalyzer.initialize();

            console.log('✅ All components initialized successfully\n');
            return true;

        } catch (error) {
            console.error(`❌ Initialization failed: ${error.message}`);
            this.results.errors.push(`Initialization: ${error.message}`);
            throw error;
        }
    }

    /**
     * Stage 1: Collect security data from Firewalla
     */
    async collectSecurityData() {
        const stageStart = Date.now();
        console.log('📡 STAGE 1: Collecting security data from Firewalla...');

        try {
            const collectionResult = await this.collector.run();

            if (!collectionResult.success) {
                throw new Error(collectionResult.error || 'Collection failed');
            }

            // Load the collected data
            const securityData = JSON.parse(await fs.readFile(collectionResult.data_file, 'utf8'));

            this.results.stages.collection = {
                success: true,
                duration_ms: Date.now() - stageStart,
                data_file: collectionResult.data_file,
                summary: collectionResult.summary,
                categories: Object.keys(securityData.categories || {}).length,
                total_events: Object.values(securityData.categories || {})
                    .filter(cat => cat.status === 'success')
                    .reduce((sum, cat) => sum + (cat.total_lines || 0), 0)
            };

            console.log(`✅ Collection completed in ${this.results.stages.collection.duration_ms}ms`);
            console.log(`📊 Collected ${this.results.stages.collection.total_events} security events`);
            console.log(`📂 Data saved: ${path.basename(collectionResult.data_file)}\n`);

            return securityData;

        } catch (error) {
            this.results.stages.collection = {
                success: false,
                duration_ms: Date.now() - stageStart,
                error: error.message
            };
            console.error(`❌ Stage 1 failed: ${error.message}\n`);
            throw error;
        }
    }

    /**
     * Stage 2: Filter and classify threat IPs
     */
    async filterThreats(securityData) {
        const stageStart = Date.now();
        console.log('🔍 STAGE 2: Filtering and classifying threats...');

        try {
            // Extract all unique IPs from security data
            const allIPs = new Set();

            for (const [category, categoryData] of Object.entries(securityData.categories || {})) {
                if (categoryData.unique_ips) {
                    categoryData.unique_ips.forEach(ip => allIPs.add(ip));
                }
            }

            const uniqueIPs = Array.from(allIPs);
            console.log(`🔢 Found ${uniqueIPs.length} unique IP addresses`);

            // Filter IPs through threat intelligence
            const filteredResults = await this.threatFilter.filterIPBatch(uniqueIPs, {
                source: 'security_digest',
                analysis_date: this.startTime.toISOString()
            });

            // Update cache
            await this.threatFilter.saveCache();

            // Clean up expired entries
            const cleanedCount = await this.threatFilter.cleanupCache();

            this.results.stages.filtering = {
                success: true,
                duration_ms: Date.now() - stageStart,
                input_ips: uniqueIPs.length,
                should_scan: filteredResults.should_scan.length,
                cached: filteredResults.cached.length,
                whitelisted: filteredResults.whitelisted.length,
                errors: filteredResults.errors.length,
                cache_cleaned: cleanedCount
            };

            console.log(`✅ Filtering completed in ${this.results.stages.filtering.duration_ms}ms`);
            console.log(`📈 Results: ${filteredResults.should_scan.length} to scan, ${filteredResults.cached.length} cached, ${filteredResults.whitelisted.length} whitelisted`);
            if (cleanedCount > 0) {
                console.log(`🧹 Cleaned ${cleanedCount} expired cache entries`);
            }
            console.log('');

            return filteredResults;

        } catch (error) {
            this.results.stages.filtering = {
                success: false,
                duration_ms: Date.now() - stageStart,
                error: error.message
            };
            console.error(`❌ Stage 2 failed: ${error.message}\n`);
            throw error;
        }
    }

    /**
     * Stage 3: AI-powered security analysis
     */
    async analyzeThreats(securityData, filteredIPs) {
        const stageStart = Date.now();
        console.log('🤖 STAGE 3: AI-powered security analysis...');

        try {
            const analysis = await this.claudeAnalyzer.analyzeSecurityData(securityData, filteredIPs);

            this.results.stages.analysis = {
                success: true,
                duration_ms: Date.now() - stageStart,
                risk_level: analysis.ai_analysis.risk_level,
                risk_label: analysis.ai_analysis.risk_label,
                confidence: analysis.ai_analysis.confidence,
                concerns_count: analysis.ai_analysis.primary_concerns.length,
                actions_count: analysis.ai_analysis.immediate_actions.length,
                tokens_used: analysis.metadata.tokens_used,
                fallback_used: !!analysis.ai_analysis.fallback
            };

            console.log(`✅ Analysis completed in ${this.results.stages.analysis.duration_ms}ms`);
            console.log(`📊 Risk Assessment: ${analysis.ai_analysis.risk_level}/5 (${analysis.ai_analysis.risk_label})`);
            console.log(`🧠 Confidence: ${Math.round(analysis.ai_analysis.confidence * 100)}%`);
            console.log(`💡 Generated ${analysis.ai_analysis.primary_concerns.length} concerns, ${analysis.ai_analysis.immediate_actions.length} actions`);

            if (analysis.metadata.tokens_used) {
                console.log(`🎯 API Usage: ~${analysis.metadata.tokens_used} tokens`);
            }

            if (analysis.ai_analysis.fallback) {
                console.log(`⚠️  Used fallback analysis (Claude unavailable)`);
            }
            console.log('');

            return analysis;

        } catch (error) {
            this.results.stages.analysis = {
                success: false,
                duration_ms: Date.now() - stageStart,
                error: error.message
            };
            console.error(`❌ Stage 3 failed: ${error.message}\n`);
            throw error;
        }
    }

    /**
     * Stage 4: Generate mobile-optimized email
     */
    async generateEmail(securityData, filteredIPs, analysis) {
        const stageStart = Date.now();
        console.log('📧 STAGE 4: Generating mobile-optimized email...');

        try {
            // Load email template
            const templatePath = path.join(__dirname, 'email', 'template.html');
            let template = await fs.readFile(templatePath, 'utf8');

            // Prepare template variables
            const templateVars = this.prepareTemplateVariables(securityData, filteredIPs, analysis);

            // Simple template variable replacement
            for (const [key, value] of Object.entries(templateVars)) {
                const regex = new RegExp(`{{${key}}}`, 'g');
                template = template.replace(regex, value);
            }

            // Handle conditional sections (basic implementation)
            template = this.processConditionalSections(template, templateVars);

            // Calculate email size
            const emailSize = Buffer.byteLength(template, 'utf8');
            const targetSize = (this.config.resource_limits?.max_email_size_kb || 100) * 1024;

            this.results.stages.email_generation = {
                success: true,
                duration_ms: Date.now() - stageStart,
                email_size_bytes: emailSize,
                email_size_kb: Math.round(emailSize / 1024 * 10) / 10,
                target_size_kb: Math.round(targetSize / 1024),
                size_compliant: emailSize <= targetSize,
                template_vars: Object.keys(templateVars).length
            };

            console.log(`✅ Email generated in ${this.results.stages.email_generation.duration_ms}ms`);
            console.log(`📏 Email size: ${this.results.stages.email_generation.email_size_kb}KB (target: ${this.results.stages.email_generation.target_size_kb}KB)`);

            if (!this.results.stages.email_generation.size_compliant) {
                console.log(`⚠️  Email size exceeds target - consider optimization`);
            }
            console.log('');

            return template;

        } catch (error) {
            this.results.stages.email_generation = {
                success: false,
                duration_ms: Date.now() - stageStart,
                error: error.message
            };
            console.error(`❌ Stage 4 failed: ${error.message}\n`);
            throw error;
        }
    }

    /**
     * Prepare template variables for email generation
     */
    prepareTemplateVariables(securityData, filteredIPs, analysis) {
        const now = new Date();
        const threatSummary = analysis.threat_summary;
        const aiAnalysis = analysis.ai_analysis;

        // Basic variables
        const vars = {
            // Header
            header_icon: '🔒',
            header_title: this.config.email?.subject_prefix || 'Security Digest',
            timestamp: now.toLocaleString('en-US', {
                timeZone: this.config.schedule?.timezone || 'America/Chicago',
                weekday: 'long',
                year: 'numeric',
                month: 'long',
                day: 'numeric',
                hour: 'numeric',
                minute: '2-digit'
            }),

            // Executive summary
            executive_summary: aiAnalysis.executive_summary ||
                `Security analysis for ${now.toLocaleDateString()} shows ${threatSummary.total_events} events with ${aiAnalysis.risk_label.toLowerCase()} risk level.`,

            // Threat cards
            critical_threats: threatSummary.top_threat_ips.filter(t => t.risk_score > 100).length,
            auth_failures: threatSummary.auth_failures,
            port_scans: threatSummary.port_scans,
            blocked_connections: threatSummary.firewall_blocks,

            // AI Analysis
            overall_risk_level: aiAnalysis.risk_label.toLowerCase().replace('-', '_'),
            overall_risk_label: aiAnalysis.risk_label,
            ai_assessment: this.formatAIAssessment(aiAnalysis),

            // Footer
            generation_time: now.toLocaleTimeString(),
            subject: `${this.config.email?.subject_prefix || '🔒 Security Digest'} - ${now.toLocaleDateString()}`
        };

        // Always generate charts for summary data
        const ChartGenerator = require('./visualization/chart-generator');
        const chartGenerator = new ChartGenerator();

        // Create threat distribution chart
        const threatData = {
            auth_failures: threatSummary.auth_failures || 0,
            port_scans: threatSummary.port_scans || 0,
            firewall_blocks: threatSummary.firewall_blocks || 0,
            suspicious_connections: threatSummary.suspicious_connections || 1 // Show at least the connection data we have
        };

        try {
            const pieChart = chartGenerator.generateThreatDistribution(threatData);
            vars.chart_data = chartGenerator.svgToBase64(pieChart);
        } catch (error) {
            console.warn('⚠️  Chart generation failed:', error.message);
        }

        // Top threats (conditional) - include enhanced threat intelligence
        if (threatSummary.top_threat_ips.length > 0) {
            vars.top_threats = threatSummary.top_threat_ips.slice(0, 5).map((threat, index) => {
                // Find enhanced analysis data from threat filter results
                const enhancedThreat = filteredIPs.should_scan?.find(t => t.ip === threat.ip) ||
                                     filteredIPs.cached?.find(t => t.ip === threat.ip);

                return {
                    ip: threat.ip,
                    risk_level: threat.risk_score > 100 ? 'high' : threat.risk_score > 50 ? 'medium' : 'low',
                    risk_label: threat.risk_score > 100 ? 'HIGH RISK' : threat.risk_score > 50 ? 'MEDIUM' : 'LOW',
                    attempts: threat.attempts,
                    categories: threat.categories.join(', '),
                    '@index_plus_1': index + 1,
                    // Include enhanced threat intelligence if available
                    analysis: enhancedThreat?.analysis ? {
                        dns: {
                            hostname: enhancedThreat.analysis.dns?.hostname || null,
                            forward_lookup_matches: enhancedThreat.analysis.dns?.forward_lookup_matches || false
                        },
                        whois: {
                            org: enhancedThreat.analysis.whois?.org || null,
                            country: enhancedThreat.analysis.whois?.country || null,
                            asn: enhancedThreat.analysis.whois?.asn || null,
                            network: enhancedThreat.analysis.whois?.network || null
                        },
                        reputation: {
                            malicious: enhancedThreat.analysis.risk_indicators?.reputation_flagged || false
                        }
                    } : null
                };
            });
        }

        // Action items (conditional)
        if (aiAnalysis.immediate_actions.length > 0) {
            vars.action_items = aiAnalysis.immediate_actions.slice(0, 3);
        }

        return vars;
    }

    /**
     * Format AI assessment for email display
     */
    formatAIAssessment(aiAnalysis) {
        let assessment = aiAnalysis.executive_summary || 'Security analysis completed.';

        if (aiAnalysis.primary_concerns.length > 0) {
            assessment += `\\n\\nKey Concerns: ${aiAnalysis.primary_concerns.slice(0, 2).join(', ')}.`;
        }

        if (aiAnalysis.confidence < 0.7) {
            assessment += ' Analysis confidence is limited due to data availability.';
        }

        return assessment;
    }

    /**
     * Get geographic location for IP address
     */
    getIPLocation(ip) {
        // Simple classification based on IP ranges
        if (ip.startsWith('127.') || ip.startsWith('192.168.') || ip.startsWith('10.') || ip.startsWith('172.16.')) {
            return 'Local Network';
        }

        // Common known IP ranges
        if (ip.startsWith('8.8.8.') || ip.startsWith('8.8.4.')) {
            return '🇺🇸 Google DNS';
        }
        if (ip.startsWith('1.1.1.') || ip.startsWith('1.0.0.')) {
            return '🇺🇸 Cloudflare';
        }

        // For actual geographic lookup, we'd use a service like IPInfo or MaxMind
        // For now, return country based on common threat IP patterns
        const firstOctet = parseInt(ip.split('.')[0]);
        if (firstOctet >= 1 && firstOctet <= 50) {
            return '🇺🇸 United States';
        } else if (firstOctet >= 51 && firstOctet <= 100) {
            return '🇪🇺 Europe';
        } else if (firstOctet >= 101 && firstOctet <= 150) {
            return '🇦🇸 Asia';
        } else if (firstOctet >= 185 && firstOctet <= 195) {
            return '🇷🇺 Russia/Eastern Europe';
        } else if (firstOctet >= 200 && firstOctet <= 220) {
            return '🇨🇳 China/Asia-Pacific';
        }

        return '🌍 Unknown Region';
    }

    /**
     * Process conditional sections in template (basic implementation)
     */
    processConditionalSections(template, vars) {
        // Process top_threats section
        if (!vars.top_threats || vars.top_threats.length === 0) {
            template = template.replace(/{{#if top_threats}}[\s\S]*?{{\/if}}/g, '');
        } else {
            // Remove the if wrapper but keep content, then process the each loop
            template = template.replace(/{{#if top_threats}}/g, '');

            // Process {{#each top_threats}} loop
            const eachMatch = template.match(/{{#each top_threats}}([\s\S]*?){{\/each}}/);
            if (eachMatch) {
                let eachContent = '';
                vars.top_threats.forEach((threat, index) => {
                    let itemHtml = eachMatch[1];

                    // Replace flat threat properties
                    Object.keys(threat).forEach(key => {
                        if (typeof threat[key] !== 'object') {
                            itemHtml = itemHtml.replace(new RegExp(`{{${key}}}`, 'g'), threat[key] || '');
                        }
                    });

                    // Handle nested analysis properties
                    if (threat.analysis) {
                        console.log(`🔍 Processing analysis for ${threat.ip} - has DNS: ${!!threat.analysis.dns}, has WHOIS: ${!!threat.analysis.whois}, has reputation: ${!!threat.analysis.reputation}`);
                        // DNS properties
                        if (threat.analysis.dns) {
                            itemHtml = itemHtml.replace(/{{analysis\.dns\.hostname}}/g, threat.analysis.dns.hostname || '');
                            itemHtml = itemHtml.replace(/{{analysis\.dns\.forward_lookup_matches}}/g, threat.analysis.dns.forward_lookup_matches || false);

                            // Handle DNS mismatch warning conditional
                            const dnsWarningMatch = itemHtml.match(/{{#unless analysis\.dns\.forward_lookup_matches}}(.*?){{\/unless}}/g);
                            if (dnsWarningMatch) {
                                dnsWarningMatch.forEach(match => {
                                    const content = match.replace(/{{#unless analysis\.dns\.forward_lookup_matches}}(.*?){{\/unless}}/, '$1');
                                    const replacement = threat.analysis.dns.forward_lookup_matches ? '' : content;
                                    itemHtml = itemHtml.replace(match, replacement);
                                });
                            }
                        }

                        // WHOIS properties
                        if (threat.analysis.whois) {
                            console.log(`🐛 WHOIS data for ${threat.ip}:`, JSON.stringify(threat.analysis.whois));
                            itemHtml = itemHtml.replace(/{{analysis\.whois\.org}}/g, threat.analysis.whois.org || '');
                            itemHtml = itemHtml.replace(/{{analysis\.whois\.country}}/g, threat.analysis.whois.country || '');
                            itemHtml = itemHtml.replace(/{{analysis\.whois\.asn}}/g, threat.analysis.whois.asn || '');
                            itemHtml = itemHtml.replace(/{{analysis\.whois\.network}}/g, threat.analysis.whois.network || '');
                        }

                        // Reputation properties and malicious warning
                        if (threat.analysis.reputation) {
                            console.log(`🐛 Debug malicious flag for ${threat.ip}:`, threat.analysis.reputation.malicious);
                            itemHtml = itemHtml.replace(/{{analysis\.reputation\.malicious}}/g, threat.analysis.reputation.malicious || false);

                            // Handle malicious threat warning conditional
                            const maliciousWarningMatch = itemHtml.match(/{{#if analysis\.reputation\.malicious}}(.*?){{\/if}}/gs);
                            if (maliciousWarningMatch) {
                                console.log(`🐛 Found malicious warning template for ${threat.ip}, malicious value:`, threat.analysis.reputation.malicious);
                                maliciousWarningMatch.forEach(match => {
                                    const content = match.replace(/{{#if analysis\.reputation\.malicious}}(.*?){{\/if}}/s, '$1');
                                    const replacement = threat.analysis.reputation.malicious ? content : '';
                                    console.log(`🐛 Replacing malicious warning: malicious=${threat.analysis.reputation.malicious}, replacement="${replacement}"`);
                                    itemHtml = itemHtml.replace(match, replacement);
                                });
                            } else {
                                console.log(`🐛 NO malicious warning template found for ${threat.ip}`);
                            }
                        }
                    } else {
                        console.log(`⚠️ No analysis data found for ${threat.ip}`);
                        // Remove all analysis-related template variables if no analysis data
                        itemHtml = itemHtml.replace(/{{analysis\..*?}}/g, '');
                        itemHtml = itemHtml.replace(/{{#unless.*?}}.*?{{\/unless}}/gs, '');
                        itemHtml = itemHtml.replace(/{{#if analysis\..*?}}.*?{{\/if}}/gs, '');
                    }

                    itemHtml = itemHtml.replace(/{{@index_plus_1}}/g, index + 1);
                    eachContent += itemHtml;
                });
                template = template.replace(/{{#each top_threats}}[\s\S]*?{{\/each}}/, eachContent);
            }

            template = template.replace(/{{\/if}}/g, '');
        }

        // Process action_items section
        if (!vars.action_items || vars.action_items.length === 0) {
            template = template.replace(/{{#if action_items}}[\s\S]*?{{\/if}}/g, '');
        } else {
            // Remove the if wrapper but keep content, then process the each loop
            template = template.replace(/{{#if action_items}}/g, '');

            // Process {{#each action_items}} loop
            const eachMatch = template.match(/{{#each action_items}}([\s\S]*?){{\/each}}/);
            if (eachMatch) {
                let eachContent = '';
                vars.action_items.forEach((action, index) => {
                    let itemHtml = eachMatch[1];
                    itemHtml = itemHtml.replace(/{{@index_plus_1}}/g, index + 1);
                    itemHtml = itemHtml.replace(/{{this}}/g, action);
                    eachContent += itemHtml;
                });
                template = template.replace(/{{#each action_items}}[\s\S]*?{{\/each}}/, eachContent);
            }

            template = template.replace(/{{\/if}}/g, '');
        }

        // Process chart_data section
        if (!vars.chart_data) {
            template = template.replace(/{{#if chart_data}}[\s\S]*?{{\/if}}/g, '');
        } else {
            template = template.replace(/{{#if chart_data}}/g, '');
            template = template.replace(/{{\/if}}/g, '');
        }

        // Clean up any remaining handlebars artifacts
        template = template.replace(/{{[^}]*}}/g, '');

        return template;
    }

    /**
     * Stage 5: Send email via SMTP
     */
    async sendEmail(emailHTML) {
        const stageStart = Date.now();
        console.log('📮 STAGE 5: Sending email...');

        try {
            // Create SMTP transporter
            const transporter = nodemailer.createTransport({
                host: this.config.email.smtp_server,
                port: this.config.email.smtp_port,
                secure: this.config.email.use_tls || false,
                auth: this.config.email.username ? {
                    user: this.config.email.username,
                    pass: this.config.email.password
                } : undefined,
                tls: {
                    rejectUnauthorized: false // For local SMTP servers
                }
            });

            // Prepare email
            const subject = `${this.config.email.subject_prefix || '🔒 Security Digest'} - ${new Date().toLocaleDateString()}`;

            const mailOptions = {
                from: this.config.email.from,
                to: this.config.email.to,
                subject: subject,
                html: emailHTML,
                // Add text version for accessibility
                text: this.generateTextVersion(emailHTML)
            };

            // Send email
            const result = await transporter.sendMail(mailOptions);

            this.results.stages.email_delivery = {
                success: true,
                duration_ms: Date.now() - stageStart,
                message_id: result.messageId,
                recipient: this.config.email.to,
                subject: subject
            };

            console.log(`✅ Email sent in ${this.results.stages.email_delivery.duration_ms}ms`);
            console.log(`📧 Recipient: ${this.config.email.to}`);
            console.log(`📝 Subject: ${subject}`);
            console.log('');

            return result;

        } catch (error) {
            this.results.stages.email_delivery = {
                success: false,
                duration_ms: Date.now() - stageStart,
                error: error.message
            };
            console.error(`❌ Stage 5 failed: ${error.message}\n`);
            throw error;
        }
    }

    /**
     * Generate basic text version of email for accessibility
     */
    generateTextVersion(html) {
        // Basic HTML to text conversion
        return html
            .replace(/<style[^>]*>.*?<\/style>/gs, '')
            .replace(/<[^>]*>/g, '')
            .replace(/\\n\\s*\\n/g, '\\n')
            .trim();
    }

    /**
     * Main workflow execution
     */
    async run() {
        const workflowStart = Date.now();

        try {
            // Initialize system
            await this.initialize();

            // Check resource limits
            const maxRuntime = (this.config.resource_limits?.max_runtime_minutes || 5) * 60 * 1000;
            const runtimeCheck = setInterval(() => {
                if (Date.now() - workflowStart > maxRuntime) {
                    console.error(`❌ Workflow exceeded maximum runtime of ${maxRuntime/60000} minutes`);
                    process.exit(1);
                }
            }, 30000); // Check every 30 seconds

            console.log(`⏱️  Maximum runtime: ${maxRuntime/60000} minutes\\n`);

            // Execute workflow stages
            const securityData = await this.collectSecurityData();
            const filteredIPs = await this.filterThreats(securityData);
            const analysis = await this.analyzeThreats(securityData, filteredIPs);
            const emailHTML = await this.generateEmail(securityData, filteredIPs, analysis);
            await this.sendEmail(emailHTML);

            // Clear runtime check
            clearInterval(runtimeCheck);

            // Success!
            const totalDuration = Date.now() - workflowStart;
            this.results.success = true;
            this.results.metadata = {
                total_duration_ms: totalDuration,
                total_duration_minutes: Math.round(totalDuration / 60000 * 100) / 100,
                stages_completed: Object.keys(this.results.stages).length,
                end_time: new Date().toISOString()
            };

            console.log(`🎉 SUCCESS! Security digest completed in ${this.results.metadata.total_duration_minutes} minutes`);
            console.log(`📊 Summary: ${this.results.stages.collection?.total_events || 0} events, ${this.results.stages.filtering?.should_scan || 0} threats analyzed`);
            console.log(`📧 Email delivered to ${this.config.email.to}`);

            return this.results;

        } catch (error) {
            const totalDuration = Date.now() - workflowStart;
            this.results.success = false;
            this.results.metadata = {
                total_duration_ms: totalDuration,
                total_duration_minutes: Math.round(totalDuration / 60000 * 100) / 100,
                end_time: new Date().toISOString(),
                final_error: error.message
            };

            console.error(`\\n💥 WORKFLOW FAILED after ${this.results.metadata.total_duration_minutes} minutes`);
            console.error(`❌ Error: ${error.message}`);

            return this.results;
        }
    }

    /**
     * Generate execution report for monitoring
     */
    async generateReport() {
        const reportData = {
            ...this.results,
            config_summary: {
                firewalla_host: this.config?.firewalla?.host || 'not_configured',
                email_recipient: this.config?.email?.to || 'not_configured',
                resource_limits: this.config?.resource_limits || {}
            },
            system_info: {
                node_version: process.version,
                platform: process.platform,
                memory_usage: process.memoryUsage(),
                uptime: process.uptime()
            }
        };

        const reportFile = path.join(__dirname, 'data', `digest-report-${new Date().toISOString().split('T')[0]}.json`);

        try {
            await fs.mkdir(path.dirname(reportFile), { recursive: true });
            await fs.writeFile(reportFile, JSON.stringify(reportData, null, 2));
            console.log(`📄 Execution report: ${path.basename(reportFile)}`);
        } catch (error) {
            console.warn(`⚠️  Could not save execution report: ${error.message}`);
        }

        return reportData;
    }
}

// Allow running as standalone script
if (require.main === module) {
    const digest = new SecurityDigest();

    digest.run()
        .then(async (results) => {
            await digest.generateReport();
            process.exit(results.success ? 0 : 1);
        })
        .catch(async (error) => {
            console.error(`💥 Fatal error: ${error.message}`);
            await digest.generateReport();
            process.exit(1);
        });
}

module.exports = SecurityDigest;