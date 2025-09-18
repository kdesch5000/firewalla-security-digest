# Firewalla Security Digest - Project Design

## 🎯 Project Overview

A lightweight, AI-powered daily security digest that analyzes Firewalla firewall logs and delivers mobile-optimized email reports with intelligent threat assessment and actionable security insights.

## 📋 Core Requirements

### Primary Capabilities
1. **Mobile-Optimized Email**: Well-formatted emails optimized for iPhone Mail client
2. **Visual Connection Summary**: Charts and graphics showing inbound/outbound connection patterns
3. **Intelligent Connection Classification**: Understand SSH, web traffic, VPN, DNS, etc.
4. **AI Security Assessment**: Claude Code analysis with security recommendations
5. **Threat Focus**: Prioritize unauthorized logins, port scans, malicious activity

### Resource Efficiency Requirements
- **Minimal Load**: Don't burden the Firewalla box with heavy processing
- **Disk Efficiency**: Limit disk usage, prefer in-memory processing
- **CPU Efficiency**: Lightweight operations, <5 minute daily runtime
- **Smart Caching**: Cache threat scan results to avoid redundant API calls
- **Focus on Real Threats**: Skip well-known IPs (8.8.8.8, AWS, etc.)

## 🏗️ Architecture Design

### High-Level Architecture
```
┌─────────────────────────────────────────────────────────────────┐
│              LIGHTWEIGHT SECURITY DIGEST                        │
│                    (Minimal Resource Usage)                     │
└─────────────────────────────────────────────────────────────────┘

┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐
│ FIREWALLA       │    │  SMART FILTER   │    │ CACHED INTEL    │
│ • Minimal SSH   │────▶│ • Skip Known    │◄───│ • 7d Suspects   │
│ • Log Streaming │    │ • Focus Threats │    │ • 30d Legit     │
│ • Security Only │    │ • 95% Reduction │    │ • No Re-scan    │
└─────────────────┘    └─────────────────┘    └─────────────────┘
         │                        │                        │
         │              ┌─────────▼─────────┐              │
         │              │ CLAUDE AI AGENT   │◄─────────────┘
         │              │ • Threat Analysis │
         │              │ • 50 IPs max/day  │
         │              │ • Context-aware   │
         │              └─────────┬─────────┘
         │                        │
┌────────▼─────────┐    ┌─────────▼─────────┐    ┌─────────────────┐
│ LIGHTWEIGHT      │    │ SIMPLE CHARTS     │    │ MOBILE EMAIL    │
│ LOG READER       │    │ • Chart.js only   │    │ • Inline CSS    │
│ • Stream process │    │ • No Puppeteer    │    │ • Base64 images │
│ • No disk writes │    │ • SVG preferred   │    │ • <100KB total  │
└──────────────────┘    └───────────────────┘    └─────────┬───────┘
                                 │                          │
                    ┌────────────▼───────────────┐         │
                    │   DAILY ORCHESTRATOR       │         │
                    │  • 6AM trigger only        │         │
                    │  • 5-minute max runtime    │         │
                    │  • Memory-only processing  │         │
                    └────────────────────────────┘         │
                                 │                          │
                                 └──────────────────────────┘
```

## 🚀 Lightweight Data Collection Strategy

Since the firewalla-ip-monitor is no longer running, we need a minimal-impact approach:

### Collection Approach
1. **Single SSH Session**: One connection per day, multiple commands batched
2. **Server-Side Filtering**: Run filtering on Firewalla to minimize data transfer
3. **Security-Only Logs**: Focus on authentication, blocks, scans
4. **Recent Data Only**: Last 24 hours maximum
5. **Compressed Transfer**: gzip data before transfer

### Efficient Commands
```bash
# Single SSH session with multiple efficient commands
ssh pi@[your-firewalla-host] "
  # Auth failures (SSH brute force attempts)
  grep 'authentication failure' /var/log/auth.log | tail -100;

  # Blocked connections (firewall drops)
  grep 'BLOCK' /var/log/firemain.log | tail -200;

  # Port scans and probes
  grep -E '(scan|probe)' /var/log/firemain.log | tail -100;

  # Connection tracking for suspicious activity
  grep -E 'ESTABLISHED.*unknown' /proc/net/nf_conntrack | head -50
" | gzip | base64
```

### Data Minimization Strategy
- **Pre-filter on Firewalla**: Only security-relevant events
- **Time-bounded**: Last 24 hours only
- **Size limits**: Maximum 100-200 log entries per category
- **No bulk collection**: Avoid large log dumps

## 🎯 Smart Threat Filtering

### IP Classification Tiers
```javascript
const IP_TIERS = {
  // Never scan - waste of resources
  WHITELIST: [
    '8.8.8.8', '1.1.1.1',           // Public DNS
    /^.*\.amazonaws\.com$/,          // AWS
    /^.*\.googleapis\.com$/,         // Google
    /^.*\.microsoft\.com$/,          // Microsoft
    /^.*\.(netflix|spotify)\.com$/   // Streaming
  ],

  // Scan immediately - likely threats
  PRIORITY_SCAN: [
    'unknown_ranges',                // No reverse DNS
    'suspicious_geos',               // High-risk countries
    'failed_auth_sources',           // SSH brute force
    'port_scan_origins'              // Reconnaissance
  ],

  // Scan if cache expired (30 days)
  LOW_PRIORITY: [
    'cloud_providers',               // Major hosting
    'cdn_networks',                  // Content delivery
    'legitimate_services'            // Known good
  ]
};
```

### Caching Strategy
- **Priority Cache**: 7-day expiration for suspicious IPs
- **Standard Cache**: 30-day expiration for cloud providers
- **Permanent Whitelist**: Never scan known good services
- **Cache file**: JSON format, <1MB size limit

## 📊 Resource Optimization

### Performance Targets
- **Runtime**: <5 minutes daily execution
- **Memory**: <100MB peak usage
- **Disk**: No permanent storage beyond cache
- **Network**: <50 API calls/day
- **Firewalla Impact**: <30 seconds SSH connection time

### Efficiency Techniques
1. **Stream Processing**: No large data structures in memory
2. **Batch Operations**: Single SSH session for all data
3. **Smart Filtering**: 95% data reduction through whitelisting
4. **Rate Limiting**: 1-second delay between threat intel calls
5. **Compression**: gzip all data transfers

## 📧 Mobile-Optimized Email Design

### Email Template Features
- **iPhone Mail Optimized**: Proper viewport, touch-friendly
- **Dark Mode Support**: CSS variables for theme switching
- **Responsive Design**: Scales from mobile to desktop
- **Inline CSS**: Maximum compatibility across email clients
- **Size Target**: <100KB total email size

### Content Structure
1. **Executive Summary** (first 100 words)
2. **Threat Count Cards** (visual indicators)
3. **Top 5 Suspicious IPs** (with context)
4. **Simple SVG Charts** (not bitmap images)
5. **AI Security Assessment** (Claude's analysis)
6. **3 Action Items Maximum** (focused recommendations)

## 🧠 AI Integration Strategy

### Claude Code Integration
```javascript
const generateSecurityAssessment = async (threatSummary) => {
  const prompt = `
    Analyze this 24h security summary:
    - ${threatSummary.scans} port scans from ${threatSummary.unique_scanners} IPs
    - ${threatSummary.auth_fails} failed login attempts
    - ${threatSummary.suspicious_ips} unknown/suspicious connections
    - Top threats: ${threatSummary.top_5_ips}

    Provide: Risk level (1-5), top 3 actions, 1 sentence assessment.
  `;
  // <500 tokens in, ~200 tokens out = minimal API usage
};
```

### AI Efficiency
- **Minimal Prompts**: <500 tokens input
- **Focused Output**: Risk score + 3 actions + summary
- **Context-Aware**: Include baseline behavior information
- **Cost-Effective**: ~$0.01 per daily analysis

## 📁 Project Structure

```
firewalla-security-digest/
├── PROJECT_DESIGN.md           # This file - complete project documentation
├── digest.js                   # Main orchestrator (single file)
├── collectors/
│   └── firewalla-collector.js  # Lightweight data collection
├── analysis/
│   ├── threat-filter.js        # Smart IP classification
│   ├── claude-analyzer.js      # AI security assessment
│   └── pattern-detector.js     # Basic anomaly detection
├── visualization/
│   └── chart-generator.js      # Simple SVG chart creation
├── email/
│   ├── template.html           # Mobile-optimized email template
│   └── sender.js              # SMTP delivery service
├── config/
│   ├── settings.json          # Configuration and IP lists
│   └── cache.json             # Threat intelligence cache
└── tests/
    └── test-suite.js          # Basic functionality tests
```

## 🔄 Daily Workflow

### Execution Schedule
**06:00 AM Daily**: Single 5-minute execution window

### Process Flow
1. **Lightweight Data Collection** (60 seconds)
   - Single SSH connection to Firewalla
   - Server-side filtering for security events only
   - Compressed data transfer

2. **Smart Threat Analysis** (120 seconds)
   - Filter IPs through whitelist/cache
   - Scan 10-50 unknown/suspicious IPs only
   - Update threat intelligence cache

3. **AI Security Assessment** (60 seconds)
   - Prepare summary for Claude Code
   - Generate risk assessment and recommendations
   - Format for email consumption

4. **Email Generation** (60 seconds)
   - Create simple SVG charts
   - Build mobile-optimized HTML
   - Embed graphics as base64

5. **Delivery & Cleanup** (60 seconds)
   - SMTP email delivery
   - Clear memory buffers
   - Update cache files

## 🎯 Success Metrics

### Functional Goals
- **Threat Detection**: 99% of real security events captured
- **False Positives**: <5% of flagged IPs are legitimate
- **Email Deliverability**: 100% delivery to iPhone Mail
- **Mobile Experience**: Readable and actionable on mobile

### Performance Goals
- **Total Runtime**: <5 minutes daily
- **Memory Usage**: <100MB peak
- **Firewalla Impact**: <30 seconds SSH time
- **Email Size**: <100KB total
- **API Costs**: <$1/month

## 🚧 Implementation Phases

### Phase 1: Core Infrastructure (Week 1)
- [ ] Basic project structure
- [ ] Lightweight Firewalla collector
- [ ] Simple threat filtering
- [ ] Basic email template

### Phase 2: AI Integration (Week 2)
- [ ] Claude Code analyzer
- [ ] Threat intelligence caching
- [ ] Smart IP classification
- [ ] Chart generation

### Phase 3: Mobile Optimization (Week 3)
- [ ] iPhone Mail testing
- [ ] Dark mode support
- [ ] Responsive design refinement
- [ ] Email deliverability testing

### Phase 4: Production Deployment (Week 4)
- [ ] Systemd service setup
- [ ] Error handling and logging
- [ ] Performance optimization
- [ ] Monitoring and alerting

## 💡 Future Enhancements

### Potential Additions
- **Weekly Summary**: Trends and patterns over time
- **Emergency Alerts**: Immediate notification for critical threats
- **Integration**: Link with existing Linux Audit Tool
- **Baseline Learning**: Understand normal network behavior
- **Response Automation**: Auto-blocking repeat offenders

### Advanced Features
- **Attack Chain Analysis**: Multi-stage attack correlation
- **Behavioral Analysis**: Deviation from normal patterns
- **Forensic Timeline**: Detailed attack sequence reconstruction
- **Executive Dashboards**: High-level summaries for management

---

## 📚 References and Context

This project builds upon lessons learned from the successful firewalla-ip-monitor project, applying those insights to create a focused, efficient security digest solution. The design emphasizes resource efficiency, mobile optimization, and AI-powered threat analysis while maintaining the high standards of documentation and production readiness demonstrated in previous projects.

**Created**: 2025-09-17
**Last Updated**: 2025-09-17
**Status**: Design Phase Complete - Ready for Implementation