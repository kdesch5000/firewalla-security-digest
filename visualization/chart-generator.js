#!/usr/bin/env node
/**
 * Chart Generation for Security Digest
 *
 * Creates lightweight SVG charts optimized for email embedding:
 * - Threat distribution pie charts
 * - Timeline activity charts
 * - Risk level indicators
 * - Mobile-optimized styling
 */

class ChartGenerator {
    constructor() {
        this.defaultColors = {
            critical: '#e74c3c',
            high: '#f39c12',
            medium: '#f1c40f',
            low: '#27ae60',
            info: '#3498db',
            background: '#ffffff',
            text: '#2c3e50',
            grid: '#ecf0f1'
        };
    }

    /**
     * Generate threat distribution treemap
     */
    generateThreatDistribution(data) {
        const { auth_failures, port_scans, firewall_blocks, suspicious_connections } = data;
        const total = auth_failures + port_scans + firewall_blocks + suspicious_connections;

        if (total === 0) {
            return this.generateNoDataChart('No threats detected in the last 24 hours');
        }

        const segments = [
            { label: 'Auth Failures', value: auth_failures, color: this.defaultColors.critical },
            { label: 'Port Scans', value: port_scans, color: this.defaultColors.high },
            { label: 'Firewall Blocks', value: firewall_blocks, color: this.defaultColors.medium },
            { label: 'Suspicious Connections', value: suspicious_connections, color: this.defaultColors.info }
        ].filter(segment => segment.value > 0);

        return this.createTreemapChart(segments, total, 'Threat Distribution (24h)');
    }

    /**
     * Generate risk level indicator
     */
    generateRiskIndicator(riskLevel, riskLabel) {
        const colors = {
            1: this.defaultColors.low,
            2: this.defaultColors.low,
            3: this.defaultColors.medium,
            4: this.defaultColors.high,
            5: this.defaultColors.critical
        };

        const color = colors[riskLevel] || this.defaultColors.info;
        const percentage = (riskLevel / 5) * 100;

        return `
        <svg width="300" height="120" viewBox="0 0 300 120" xmlns="http://www.w3.org/2000/svg">
            <!-- Background -->
            <rect width="300" height="120" fill="${this.defaultColors.background}" rx="8"/>

            <!-- Title -->
            <text x="150" y="25" text-anchor="middle" font-family="Arial, sans-serif" font-size="14" font-weight="bold" fill="${this.defaultColors.text}">
                Current Risk Level
            </text>

            <!-- Risk bar background -->
            <rect x="30" y="45" width="240" height="20" fill="${this.defaultColors.grid}" rx="10"/>

            <!-- Risk bar fill -->
            <rect x="30" y="45" width="${240 * (percentage / 100)}" height="20" fill="${color}" rx="10"/>

            <!-- Risk level text -->
            <text x="150" y="90" text-anchor="middle" font-family="Arial, sans-serif" font-size="18" font-weight="bold" fill="${color}">
                ${riskLevel}/5 - ${riskLabel}
            </text>

            <!-- Percentage -->
            <text x="150" y="110" text-anchor="middle" font-family="Arial, sans-serif" font-size="12" fill="${this.defaultColors.text}">
                ${percentage.toFixed(0)}% Risk Level
            </text>
        </svg>`.trim();
    }

    /**
     * Generate activity timeline chart
     */
    generateActivityTimeline(hourlyData) {
        if (!hourlyData || hourlyData.length === 0) {
            return this.generateNoDataChart('No activity timeline data available');
        }

        const maxValue = Math.max(...hourlyData.map(d => d.events));
        const barWidth = 280 / hourlyData.length;

        let bars = '';
        let labels = '';

        hourlyData.forEach((data, index) => {
            const barHeight = maxValue > 0 ? (data.events / maxValue) * 80 : 0;
            const x = 30 + (index * barWidth);
            const y = 100 - barHeight;

            // Bar
            bars += `<rect x="${x}" y="${y}" width="${barWidth - 2}" height="${barHeight}" fill="${this.getActivityColor(data.events, maxValue)}" rx="1"/>`;

            // Hour label (every 4 hours)
            if (index % 4 === 0) {
                labels += `<text x="${x + barWidth/2}" y="125" text-anchor="middle" font-family="Arial, sans-serif" font-size="10" fill="${this.defaultColors.text}">${data.hour}:00</text>`;
            }
        });

        return `
        <svg width="320" height="140" viewBox="0 0 320 140" xmlns="http://www.w3.org/2000/svg">
            <!-- Background -->
            <rect width="320" height="140" fill="${this.defaultColors.background}" rx="8"/>

            <!-- Title -->
            <text x="160" y="20" text-anchor="middle" font-family="Arial, sans-serif" font-size="14" font-weight="bold" fill="${this.defaultColors.text}">
                Security Activity Timeline (24h)
            </text>

            <!-- Grid lines -->
            <line x1="30" y1="40" x2="310" y2="40" stroke="${this.defaultColors.grid}" stroke-width="1"/>
            <line x1="30" y1="70" x2="310" y2="70" stroke="${this.defaultColors.grid}" stroke-width="1"/>
            <line x1="30" y1="100" x2="310" y2="100" stroke="${this.defaultColors.grid}" stroke-width="1"/>

            <!-- Bars -->
            ${bars}

            <!-- Labels -->
            ${labels}

            <!-- Y-axis label -->
            <text x="15" y="75" text-anchor="middle" font-family="Arial, sans-serif" font-size="10" fill="${this.defaultColors.text}" transform="rotate(-90 15 75)">Events</text>
        </svg>`.trim();
    }

    /**
     * Generate top threats summary chart
     */
    generateTopThreats(threats) {
        if (!threats || threats.length === 0) {
            return this.generateNoDataChart('No significant threats identified');
        }

        const maxRisk = Math.max(...threats.map(t => t.risk_score));
        let threatBars = '';

        threats.slice(0, 5).forEach((threat, index) => {
            const barWidth = (threat.risk_score / maxRisk) * 200;
            const y = 30 + (index * 25);
            const color = this.getThreatColor(threat.risk_score);

            threatBars += `
                <!-- Threat bar -->
                <rect x="100" y="${y}" width="${barWidth}" height="18" fill="${color}" rx="2"/>

                <!-- IP address -->
                <text x="95" y="${y + 13}" text-anchor="end" font-family="Monaco, monospace" font-size="11" fill="${this.defaultColors.text}">
                    ${threat.ip}
                </text>

                <!-- Risk score -->
                <text x="${105 + barWidth}" y="${y + 13}" font-family="Arial, sans-serif" font-size="10" fill="${this.defaultColors.text}">
                    ${threat.risk_score}
                </text>
            `;
        });

        return `
        <svg width="320" height="160" viewBox="0 0 320 160" xmlns="http://www.w3.org/2000/svg">
            <!-- Background -->
            <rect width="320" height="160" fill="${this.defaultColors.background}" rx="8"/>

            <!-- Title -->
            <text x="160" y="20" text-anchor="middle" font-family="Arial, sans-serif" font-size="14" font-weight="bold" fill="${this.defaultColors.text}">
                Top Threat Sources
            </text>

            <!-- Threat bars -->
            ${threatBars}

            <!-- Legend -->
            <text x="310" y="155" text-anchor="end" font-family="Arial, sans-serif" font-size="9" fill="${this.defaultColors.text}">Risk Score</text>
        </svg>`.trim();
    }

    /**
     * Create treemap chart SVG
     */
    createTreemapChart(segments, total, title) {
        const width = 280;
        const height = 160;
        const padding = 10;
        const innerWidth = width - padding * 2;
        const innerHeight = height - padding * 2;

        // Sort segments by value (largest first)
        segments.sort((a, b) => b.value - a.value);

        // Simple treemap algorithm using squarified layout
        const rects = this.squarify(segments, total, innerWidth, innerHeight, padding, padding);

        let rectElements = '';
        let legend = '';

        rects.forEach((rect, index) => {
            const fontSize = Math.min(12, Math.max(7, Math.min(rect.width / 6, rect.height / 3)));
            const textColor = this.getContrastColor(rect.color);

            rectElements += `
                <rect x="${rect.x}" y="${rect.y}" width="${rect.width}" height="${rect.height}"
                      fill="${rect.color}" stroke="${this.defaultColors.background}" stroke-width="1" rx="2"/>
            `;

            // Only add labels if rectangle is large enough to display text readably
            if (rect.width > 50 && rect.height > 25) {
                const lines = [];
                const labelWords = rect.label.split(' ');

                // For larger rectangles, show both label and value
                if (rect.width > 80 && rect.height > 40) {
                    lines.push(rect.label);
                    lines.push(`${rect.value} (${rect.percentage}%)`);
                } else if (rect.width > 65 && rect.height > 30) {
                    // Medium rectangles - show abbreviated label and value
                    const shortLabel = labelWords.length > 1 ? labelWords.map(w => w.substring(0, 5)).join(' ') : rect.label;
                    lines.push(shortLabel);
                    lines.push(`${rect.value}`);
                } else {
                    // Smaller rectangles - just show value if it fits
                    lines.push(`${rect.value}`);
                }

                lines.forEach((line, lineIndex) => {
                    const yOffset = (lineIndex - (lines.length - 1) / 2) * (fontSize + 2);
                    const fontWeight = lineIndex === 0 ? 'bold' : 'normal';
                    const adjustedFontSize = lineIndex === 0 ? fontSize : Math.max(7, fontSize - 1);

                    rectElements += `
                        <text x="${rect.x + rect.width/2}" y="${rect.y + rect.height/2 + yOffset}"
                              text-anchor="middle" font-family="Arial, sans-serif" font-size="${adjustedFontSize}"
                              font-weight="${fontWeight}" fill="${textColor}">
                            ${line}
                        </text>
                    `;
                });
            }

            // Build legend (start after title space)
            const legendY = 185 + (index * 14);
            legend += `
                <rect x="10" y="${legendY - 8}" width="12" height="12" fill="${rect.color}" rx="2"/>
                <text x="28" y="${legendY + 2}" font-family="Arial, sans-serif" font-size="10" fill="${this.defaultColors.text}">
                    ${rect.label}: ${rect.value} events (${rect.percentage}%)
                </text>
            `;
        });

        const totalHeight = Math.max(260, 185 + (rects.length * 14) + 30);

        return `
        <svg width="300" height="${totalHeight}" viewBox="0 0 300 ${totalHeight}" xmlns="http://www.w3.org/2000/svg">
            <!-- Background -->
            <rect width="300" height="${totalHeight}" fill="${this.defaultColors.background}" rx="8"/>

            <!-- Title -->
            <text x="150" y="20" text-anchor="middle" font-family="Arial, sans-serif" font-size="14" font-weight="bold" fill="${this.defaultColors.text}">
                ${title}
            </text>

            <!-- Treemap rectangles -->
            ${rectElements}

            <!-- Legend Title -->
            <text x="10" y="178" font-family="Arial, sans-serif" font-size="11" font-weight="bold" fill="${this.defaultColors.text}">
                Legend:
            </text>
            ${legend}

            <!-- Total -->
            <text x="150" y="${totalHeight - 10}" text-anchor="middle" font-family="Arial, sans-serif" font-size="11" fill="${this.defaultColors.text}">
                Total Events: ${total}
            </text>
        </svg>
        `;
    }

    /**
     * Simple squarified treemap layout algorithm
     */
    squarify(segments, total, width, height, offsetX, offsetY) {
        const rects = [];
        let remaining = [...segments.map(s => ({
            ...s,
            area: (s.value / total) * width * height,
            percentage: ((s.value / total) * 100).toFixed(1)
        }))];

        let currentX = offsetX;
        let currentY = offsetY + 25; // Account for title
        let availableWidth = width;
        let availableHeight = height - 25; // Account for title and footer

        while (remaining.length > 0) {
            // Take the largest remaining item
            const item = remaining.shift();

            // Calculate rectangle dimensions
            let rectWidth, rectHeight;

            if (remaining.length === 0) {
                // Last item takes all remaining space
                rectWidth = availableWidth;
                rectHeight = availableHeight;
            } else {
                // Calculate optimal dimensions based on area and available space
                const aspectRatio = availableWidth / availableHeight;

                if (aspectRatio > 1) {
                    // Wider than tall - place rectangles vertically
                    rectHeight = Math.sqrt(item.area / aspectRatio);
                    rectWidth = item.area / rectHeight;

                    // Ensure it fits
                    if (rectWidth > availableWidth) {
                        rectWidth = availableWidth;
                        rectHeight = item.area / rectWidth;
                    }
                } else {
                    // Taller than wide - place rectangles horizontally
                    rectWidth = Math.sqrt(item.area * aspectRatio);
                    rectHeight = item.area / rectWidth;

                    // Ensure it fits
                    if (rectHeight > availableHeight) {
                        rectHeight = availableHeight;
                        rectWidth = item.area / rectHeight;
                    }
                }
            }

            rects.push({
                ...item,
                x: currentX,
                y: currentY,
                width: Math.max(20, Math.min(rectWidth, availableWidth)),
                height: Math.max(15, Math.min(rectHeight, availableHeight))
            });

            // Update available space for next rectangle
            if (availableWidth > availableHeight) {
                currentX += rectWidth;
                availableWidth -= rectWidth;
            } else {
                currentY += rectHeight;
                availableHeight -= rectHeight;
            }

            // If we run out of space in one dimension, reset to other side
            if (availableWidth < 20 || availableHeight < 15) {
                if (remaining.length > 0) {
                    // Reset to remaining space
                    currentX = offsetX;
                    currentY = offsetY + 25 + (height - availableHeight - 25);
                    availableWidth = width;
                    availableHeight = Math.max(15, availableHeight);
                }
            }
        }

        return rects;
    }

    /**
     * Get contrasting text color for background
     */
    getContrastColor(backgroundColor) {
        // Simple contrast calculation
        const hex = backgroundColor.replace('#', '');
        const r = parseInt(hex.substr(0, 2), 16);
        const g = parseInt(hex.substr(2, 2), 16);
        const b = parseInt(hex.substr(4, 2), 16);
        const brightness = (r * 299 + g * 587 + b * 114) / 1000;
        return brightness > 128 ? '#000000' : '#FFFFFF';
    }

    /**
     * Create pie chart SVG
     */
    createPieChart(segments, total, title) {
        const centerX = 150;
        const centerY = 90;
        const radius = 50;

        let currentAngle = 0;
        let paths = '';
        let legends = '';

        segments.forEach((segment, index) => {
            const angle = (segment.value / total) * 2 * Math.PI;
            const x1 = centerX + Math.cos(currentAngle) * radius;
            const y1 = centerY + Math.sin(currentAngle) * radius;
            const x2 = centerX + Math.cos(currentAngle + angle) * radius;
            const y2 = centerY + Math.sin(currentAngle + angle) * radius;

            const largeArc = angle > Math.PI ? 1 : 0;

            paths += `
                <path d="M ${centerX} ${centerY} L ${x1} ${y1} A ${radius} ${radius} 0 ${largeArc} 1 ${x2} ${y2} z"
                      fill="${segment.color}" stroke="${this.defaultColors.background}" stroke-width="2"/>
            `;

            // Legend
            const legendY = 160 + (index * 15);
            legends += `
                <rect x="20" y="${legendY - 8}" width="12" height="12" fill="${segment.color}" rx="2"/>
                <text x="40" y="${legendY + 2}" font-family="Arial, sans-serif" font-size="11" fill="${this.defaultColors.text}">
                    ${segment.label}: ${segment.value} (${((segment.value/total)*100).toFixed(1)}%)
                </text>
            `;

            currentAngle += angle;
        });

        return `
        <svg width="300" height="${180 + segments.length * 15}" viewBox="0 0 300 ${180 + segments.length * 15}" xmlns="http://www.w3.org/2000/svg">
            <!-- Background -->
            <rect width="300" height="${180 + segments.length * 15}" fill="${this.defaultColors.background}" rx="8"/>

            <!-- Title -->
            <text x="150" y="25" text-anchor="middle" font-family="Arial, sans-serif" font-size="14" font-weight="bold" fill="${this.defaultColors.text}">
                ${title}
            </text>

            <!-- Pie segments -->
            ${paths}

            <!-- Center circle -->
            <circle cx="${centerX}" cy="${centerY}" r="25" fill="${this.defaultColors.background}" stroke="${this.defaultColors.grid}" stroke-width="2"/>
            <text x="${centerX}" y="${centerY - 5}" text-anchor="middle" font-family="Arial, sans-serif" font-size="12" font-weight="bold" fill="${this.defaultColors.text}">
                TOTAL
            </text>
            <text x="${centerX}" y="${centerY + 10}" text-anchor="middle" font-family="Arial, sans-serif" font-size="14" font-weight="bold" fill="${this.defaultColors.text}">
                ${total}
            </text>

            <!-- Legend -->
            ${legends}
        </svg>`.trim();
    }

    /**
     * Generate "no data" chart
     */
    generateNoDataChart(message) {
        return `
        <svg width="300" height="120" viewBox="0 0 300 120" xmlns="http://www.w3.org/2000/svg">
            <!-- Background -->
            <rect width="300" height="120" fill="${this.defaultColors.background}" rx="8" stroke="${this.defaultColors.grid}" stroke-width="1"/>

            <!-- Icon -->
            <circle cx="150" cy="45" r="15" fill="${this.defaultColors.info}" opacity="0.3"/>
            <text x="150" y="52" text-anchor="middle" font-family="Arial, sans-serif" font-size="18" fill="${this.defaultColors.info}">✓</text>

            <!-- Message -->
            <text x="150" y="80" text-anchor="middle" font-family="Arial, sans-serif" font-size="12" fill="${this.defaultColors.text}">
                ${message}
            </text>
        </svg>`.trim();
    }

    /**
     * Get color for activity level
     */
    getActivityColor(events, maxEvents) {
        const ratio = events / maxEvents;
        if (ratio > 0.8) return this.defaultColors.critical;
        if (ratio > 0.6) return this.defaultColors.high;
        if (ratio > 0.4) return this.defaultColors.medium;
        if (ratio > 0.2) return this.defaultColors.info;
        return this.defaultColors.low;
    }

    /**
     * Get color for threat risk score
     */
    getThreatColor(riskScore) {
        if (riskScore >= 100) return this.defaultColors.critical;
        if (riskScore >= 75) return this.defaultColors.high;
        if (riskScore >= 50) return this.defaultColors.medium;
        if (riskScore >= 25) return this.defaultColors.info;
        return this.defaultColors.low;
    }

    /**
     * Convert SVG to base64 for email embedding
     */
    svgToBase64(svg) {
        return Buffer.from(svg).toString('base64');
    }

    /**
     * Generate comprehensive security dashboard
     */
    generateSecurityDashboard(data) {
        const { threatSummary, aiAnalysis, topThreats } = data;

        // Create individual charts
        const threatDistribution = this.generateThreatDistribution(threatSummary);
        const riskIndicator = this.generateRiskIndicator(aiAnalysis.risk_level, aiAnalysis.risk_label);
        const topThreatsChart = this.generateTopThreats(topThreats);

        // Combine into dashboard
        const dashboard = `
        <svg width="320" height="400" viewBox="0 0 320 400" xmlns="http://www.w3.org/2000/svg">
            <!-- Background -->
            <rect width="320" height="400" fill="${this.defaultColors.background}" rx="8"/>

            <!-- Dashboard Title -->
            <text x="160" y="25" text-anchor="middle" font-family="Arial, sans-serif" font-size="16" font-weight="bold" fill="${this.defaultColors.text}">
                Security Analysis Dashboard
            </text>

            <!-- Risk Indicator (embedded) -->
            <g transform="translate(10, 40)">
                ${riskIndicator.replace(/<svg[^>]*>|<\/svg>/g, '')}
            </g>

            <!-- Threat Distribution (smaller, embedded) -->
            <g transform="translate(10, 180) scale(0.9)">
                ${threatDistribution.replace(/<svg[^>]*>|<\/svg>/g, '')}
            </g>
        </svg>`.trim();

        return dashboard;
    }

    /**
     * Generate mobile-optimized chart set
     */
    generateMobileChartSet(data) {
        const charts = {
            risk_indicator: this.generateRiskIndicator(data.aiAnalysis.risk_level, data.aiAnalysis.risk_label),
            threat_distribution: this.generateThreatDistribution(data.threatSummary),
            top_threats: this.generateTopThreats(data.topThreats)
        };

        // Convert to base64 for email embedding
        const base64Charts = {};
        for (const [key, svg] of Object.entries(charts)) {
            base64Charts[key] = this.svgToBase64(svg);
        }

        return base64Charts;
    }
}

// Allow running as standalone script for testing
if (require.main === module) {
    const generator = new ChartGenerator();

    // Test data
    const testData = {
        threatSummary: {
            auth_failures: 15,
            port_scans: 8,
            firewall_blocks: 23,
            suspicious_connections: 5
        },
        aiAnalysis: {
            risk_level: 3,
            risk_label: 'Medium'
        },
        topThreats: [
            { ip: '192.168.1.100', risk_score: 95 },
            { ip: '203.0.113.1', risk_score: 78 },
            { ip: '198.51.100.2', risk_score: 65 },
            { ip: '10.0.0.50', risk_score: 45 }
        ]
    };

    // Generate test charts
    console.log('🎨 Generating test charts...');

    const threatChart = generator.generateThreatDistribution(testData.threatSummary);
    console.log('📊 Threat Distribution Chart:', threatChart.length, 'characters');

    const riskChart = generator.generateRiskIndicator(3, 'Medium');
    console.log('⚠️ Risk Indicator Chart:', riskChart.length, 'characters');

    const topThreatsChart = generator.generateTopThreats(testData.topThreats);
    console.log('🎯 Top Threats Chart:', topThreatsChart.length, 'characters');

    const mobileCharts = generator.generateMobileChartSet(testData);
    console.log('📱 Mobile Chart Set:', Object.keys(mobileCharts).length, 'charts generated');

    console.log('\n✅ Chart generation test completed successfully!');
}

module.exports = ChartGenerator;