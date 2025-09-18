#!/usr/bin/env node
/**
 * Test Suite for Firewalla Security Digest
 *
 * Comprehensive testing of all components:
 * - Configuration validation
 * - Component integration tests
 * - Mock data processing tests
 * - Email generation tests
 */

const fs = require('fs').promises;
const path = require('path');
const assert = require('assert');

// Import components for testing
const FirewallaCollector = require('../collectors/firewalla-collector');
const ThreatFilter = require('../analysis/threat-filter');
const ClaudeAnalyzer = require('../analysis/claude-analyzer');
const ChartGenerator = require('../visualization/chart-generator');

class TestSuite {
    constructor() {
        this.tests = [];
        this.passed = 0;
        this.failed = 0;
        this.mockData = this.generateMockData();
    }

    /**
     * Generate mock data for testing
     */
    generateMockData() {
        return {
            securityData: {
                collection_timestamp: new Date().toISOString(),
                total_runtime_ms: 2500,
                categories: {
                    auth_failures: {
                        status: 'success',
                        total_lines: 15,
                        size_bytes: 2048,
                        collection_time_ms: 500,
                        sample_entries: [
                            '2025-09-17 06:00:01 sshd[12345]: Failed password for invalid user admin from 192.168.1.100 port 22 ssh2',
                            '2025-09-17 06:01:15 sshd[12346]: Failed password for root from 203.0.113.50 port 22 ssh2'
                        ],
                        unique_ips: ['192.168.1.100', '203.0.113.50', '198.51.100.25'],
                        patterns: {
                            repeated_attempts: {
                                '192.168.1.100': 8,
                                '203.0.113.50': 4,
                                '198.51.100.25': 3
                            }
                        }
                    },
                    scan_activity: {
                        status: 'success',
                        total_lines: 8,
                        size_bytes: 1024,
                        collection_time_ms: 300,
                        unique_ips: ['185.220.100.252', '104.248.1.1'],
                        patterns: {
                            repeated_attempts: {
                                '185.220.100.252': 5,
                                '104.248.1.1': 3
                            }
                        }
                    },
                    firewall_blocks: {
                        status: 'success',
                        total_lines: 23,
                        size_bytes: 3072,
                        collection_time_ms: 400,
                        unique_ips: ['10.0.0.1', '172.16.0.50'],
                        patterns: {
                            repeated_attempts: {
                                '10.0.0.1': 12,
                                '172.16.0.50': 11
                            }
                        }
                    }
                }
            },
            filteredIPs: {
                should_scan: [
                    { ip: '203.0.113.50', classification: 'unknown', priority: 'high', reason: 'no_reverse_dns', confidence: 0.8 },
                    { ip: '185.220.100.252', classification: 'suspicious', priority: 'high', reason: 'port_scanning', confidence: 0.9 }
                ],
                whitelisted: [
                    { ip: '8.8.8.8', classification: 'whitelist', reason: 'public_dns', confidence: 1.0 }
                ],
                cached: [
                    { ip: '104.248.1.1', classification: 'cloud_provider', cached: true, age_days: 5 }
                ]
            }
        };
    }

    /**
     * Add a test case
     */
    addTest(name, testFunction) {
        this.tests.push({ name, testFunction });
    }

    /**
     * Run a single test with error handling
     */
    async runTest(test) {
        try {
            console.log(`🧪 Testing: ${test.name}`);
            await test.testFunction();
            console.log(`   ✅ PASSED: ${test.name}`);
            this.passed++;
        } catch (error) {
            console.log(`   ❌ FAILED: ${test.name} - ${error.message}`);
            this.failed++;
        }
    }

    /**
     * Test configuration loading
     */
    async testConfigurationLoading() {
        // Test with example config
        const collector = new FirewallaCollector();
        await collector.loadConfig();

        assert(collector.config !== null, 'Configuration should be loaded');
        assert(collector.config.firewalla !== undefined, 'Firewalla config should exist');
        assert(collector.config.email !== undefined, 'Email config should exist');
    }

    /**
     * Test threat filter initialization
     */
    async testThreatFilterInit() {
        const filter = new ThreatFilter();
        await filter.initialize();

        assert(filter.config !== null, 'Configuration should be loaded');
        assert(filter.cache !== null, 'Cache should be initialized');
        assert(Array.isArray(filter.config.ip_classification?.whitelist_dns), 'DNS whitelist should be array');
    }

    /**
     * Test IP classification
     */
    async testIPClassification() {
        const filter = new ThreatFilter();
        await filter.initialize();

        // Test whitelist detection
        const dnsResult = await filter.classifyIP('8.8.8.8');
        assert(dnsResult.classification === 'whitelist', 'DNS servers should be whitelisted');

        // Test private IP detection
        const privateResult = await filter.classifyIP('192.168.1.1');
        assert(privateResult.classification === 'whitelist', 'Private IPs should be whitelisted');

        // Test unknown IP (should need scanning)
        const unknownResult = await filter.classifyIP('203.0.113.1');
        assert(unknownResult.should_scan === true, 'Unknown IPs should require scanning');
    }

    /**
     * Test threat analysis
     */
    async testThreatAnalysis() {
        const analyzer = new ClaudeAnalyzer();
        await analyzer.initialize();

        const summary = analyzer.prepareThreatSummary(this.mockData.securityData, this.mockData.filteredIPs);

        assert(summary.auth_failures === 15, 'Auth failures count should match');
        assert(summary.total_unique_ips === 2, 'Unique IP count should match filtered results');
        assert(Array.isArray(summary.top_threat_ips), 'Top threats should be array');
        assert(summary.top_threat_ips.length > 0, 'Should have identified threat IPs');
    }

    /**
     * Test chart generation
     */
    async testChartGeneration() {
        const generator = new ChartGenerator();

        const threatData = {
            auth_failures: 15,
            port_scans: 8,
            firewall_blocks: 23,
            suspicious_connections: 5
        };

        const pieChart = generator.generateThreatDistribution(threatData);
        assert(typeof pieChart === 'string', 'Chart should be string');
        assert(pieChart.includes('<svg'), 'Chart should be SVG format');
        assert(pieChart.includes('Threat Distribution'), 'Chart should have title');

        const riskChart = generator.generateRiskIndicator(3, 'Medium');
        assert(riskChart.includes('<svg'), 'Risk chart should be SVG');
        assert(riskChart.includes('Medium'), 'Risk chart should show level');

        // Test base64 conversion
        const base64Chart = generator.svgToBase64(pieChart);
        assert(typeof base64Chart === 'string', 'Base64 conversion should work');
        assert(base64Chart.length > 0, 'Base64 string should not be empty');
    }

    /**
     * Test email template processing
     */
    async testEmailTemplate() {
        const templatePath = path.join(__dirname, '..', 'email', 'template.html');
        const template = await fs.readFile(templatePath, 'utf8');

        assert(template.includes('{{subject}}'), 'Template should have subject variable');
        assert(template.includes('{{executive_summary}}'), 'Template should have summary variable');
        assert(template.includes('viewport'), 'Template should be mobile-responsive');
        assert(template.includes('prefers-color-scheme'), 'Template should support dark mode');

        // Test variable replacement (basic)
        const processedTemplate = template.replace('{{subject}}', 'Test Subject');
        assert(processedTemplate.includes('Test Subject'), 'Variable replacement should work');
        assert(!processedTemplate.includes('{{subject}}'), 'Variables should be replaced');
    }

    /**
     * Test data processing pipeline
     */
    async testDataProcessingPipeline() {
        // Test the full data flow without external dependencies
        const collector = new FirewallaCollector();
        await collector.loadConfig();

        // Test data processing
        const processedData = await collector.processData({
            auth_failures: {
                data: 'test line 1\\ntest line 2',
                size_bytes: 24,
                collection_time_ms: 100
            }
        });

        assert(processedData.categories !== undefined, 'Processed data should have categories');
        assert(processedData.collection_timestamp !== undefined, 'Should have timestamp');
        assert(typeof processedData.total_runtime_ms === 'number', 'Runtime should be number');
    }

    /**
     * Test resource limits and validation
     */
    async testResourceLimits() {
        const collector = new FirewallaCollector();
        await collector.loadConfig();

        // Verify resource limits are configurable
        assert(collector.config.resource_limits !== undefined, 'Resource limits should be configured');

        if (collector.config.resource_limits) {
            const limits = collector.config.resource_limits;
            assert(typeof limits.max_runtime_minutes === 'number', 'Runtime limit should be number');
            assert(typeof limits.max_memory_mb === 'number', 'Memory limit should be number');
            assert(limits.max_runtime_minutes > 0, 'Runtime limit should be positive');
            assert(limits.max_memory_mb > 0, 'Memory limit should be positive');
        }
    }

    /**
     * Test error handling
     */
    async testErrorHandling() {
        const filter = new ThreatFilter();
        await filter.initialize();

        // Test with invalid IP (will be classified as unknown due to no reverse DNS)
        const result = await filter.classifyIP('999.999.999.999');
        assert(result.classification === 'unknown' || result.classification === 'error', 'Invalid IP should return unknown or error classification');

        // Test empty data handling
        const analyzer = new ClaudeAnalyzer();
        await analyzer.initialize();

        const emptySummary = analyzer.prepareThreatSummary({}, { should_scan: [] });
        assert(emptySummary.total_events === 0, 'Empty data should result in zero events');
        assert(emptySummary.top_threat_ips.length === 0, 'Empty data should have no threat IPs');
    }

    /**
     * Test configuration security
     */
    async testConfigurationSecurity() {
        // Verify example config is sanitized
        const exampleConfigPath = path.join(__dirname, '..', 'config', 'settings.json');
        const exampleConfig = JSON.parse(await fs.readFile(exampleConfigPath, 'utf8'));

        assert(exampleConfig._github_safe !== undefined, 'Example config should be marked as GitHub safe');
        assert(exampleConfig.firewalla.host.includes('example') || exampleConfig.firewalla.host.includes('local'), 'Example host should be generic');
        assert(exampleConfig.email.from.includes('example.com'), 'Example email should use example.com');

        // Check .gitignore protection
        const gitignorePath = path.join(__dirname, '..', '.gitignore');
        const gitignore = await fs.readFile(gitignorePath, 'utf8');

        assert(gitignore.includes('settings.local.json'), 'Local config should be in .gitignore');
        assert(gitignore.includes('*.log'), 'Log files should be in .gitignore');
        assert(gitignore.includes('data/'), 'Data directory should be in .gitignore');
    }

    /**
     * Run performance benchmarks
     */
    async testPerformance() {
        const generator = new ChartGenerator();

        // Benchmark chart generation
        const start = Date.now();
        for (let i = 0; i < 10; i++) {
            generator.generateThreatDistribution({
                auth_failures: 15, port_scans: 8, firewall_blocks: 23, suspicious_connections: 5
            });
        }
        const duration = Date.now() - start;

        assert(duration < 1000, 'Chart generation should be fast (<1000ms for 10 charts)');
        console.log(`   📊 Performance: Generated 10 charts in ${duration}ms`);
    }

    /**
     * Run all tests
     */
    async runAllTests() {
        console.log('🚀 Starting Firewalla Security Digest Test Suite\\n');

        // Add all tests
        this.addTest('Configuration Loading', () => this.testConfigurationLoading());
        this.addTest('Threat Filter Initialization', () => this.testThreatFilterInit());
        this.addTest('IP Classification', () => this.testIPClassification());
        this.addTest('Threat Analysis', () => this.testThreatAnalysis());
        this.addTest('Chart Generation', () => this.testChartGeneration());
        this.addTest('Email Template Processing', () => this.testEmailTemplate());
        this.addTest('Data Processing Pipeline', () => this.testDataProcessingPipeline());
        this.addTest('Resource Limits', () => this.testResourceLimits());
        this.addTest('Error Handling', () => this.testErrorHandling());
        this.addTest('Configuration Security', () => this.testConfigurationSecurity());
        this.addTest('Performance Benchmarks', () => this.testPerformance());

        // Run all tests
        for (const test of this.tests) {
            await this.runTest(test);
        }

        // Summary
        console.log(`\\n📊 Test Results:`);
        console.log(`   ✅ Passed: ${this.passed}`);
        console.log(`   ❌ Failed: ${this.failed}`);
        console.log(`   📈 Total: ${this.tests.length}`);

        if (this.failed === 0) {
            console.log(`\\n🎉 All tests passed! The system is ready for deployment.`);
        } else {
            console.log(`\\n⚠️  ${this.failed} tests failed. Please review and fix issues before deployment.`);
        }

        return this.failed === 0;
    }
}

// Run tests if called directly
if (require.main === module) {
    const testSuite = new TestSuite();

    testSuite.runAllTests()
        .then((success) => {
            process.exit(success ? 0 : 1);
        })
        .catch((error) => {
            console.error('💥 Test suite crashed:', error.message);
            process.exit(1);
        });
}

module.exports = TestSuite;