#!/usr/bin/env node
/**
 * Setup Script for Firewalla Security Digest
 *
 * Interactive setup wizard to configure the security digest system:
 * - Creates local configuration from template
 * - Tests connectivity to Firewalla
 * - Validates email configuration
 * - Sets up systemd service (optional)
 */

const fs = require('fs').promises;
const path = require('path');
const readline = require('readline');
const { spawn } = require('child_process');

class SetupWizard {
    constructor() {
        this.rl = readline.createInterface({
            input: process.stdin,
            output: process.stdout
        });

        this.config = {
            firewalla: {},
            email: {},
            schedule: {},
            api_keys: {},
            home_location: {}
        };
    }

    /**
     * Ask user a question and return response
     */
    async ask(question, defaultValue = '') {
        return new Promise((resolve) => {
            const prompt = defaultValue ? `${question} [${defaultValue}]: ` : `${question}: `;
            this.rl.question(prompt, (answer) => {
                resolve(answer.trim() || defaultValue);
            });
        });
    }

    /**
     * Ask yes/no question
     */
    async askYesNo(question, defaultValue = false) {
        const defaultText = defaultValue ? 'Y/n' : 'y/N';
        const answer = await this.ask(`${question} [${defaultText}]`);

        if (!answer) return defaultValue;
        return answer.toLowerCase().startsWith('y');
    }

    /**
     * Welcome message and overview
     */
    async showWelcome() {
        console.log(`
🔒 Firewalla Security Digest Setup Wizard
==========================================

This wizard will help you configure the Firewalla Security Digest system.

We'll configure:
✓ Firewalla connection settings
✓ Email delivery configuration
✓ Schedule and automation
✓ Optional API integrations

Let's get started!
`);
        await this.ask('Press Enter to continue...');
    }

    /**
     * Configure Firewalla connection
     */
    async configureFirewalla() {
        console.log('\\n📡 Firewalla Configuration');
        console.log('============================');

        this.config.firewalla.host = await this.ask('Firewalla hostname or IP address', 'firewalla.local');
        this.config.firewalla.user = await this.ask('SSH username', 'pi');
        this.config.firewalla.port = parseInt(await this.ask('SSH port', '22'));

        const defaultKeyPath = path.join(require('os').homedir(), '.ssh', 'id_rsa');
        this.config.firewalla.ssh_key_path = await this.ask('SSH private key path', defaultKeyPath);

        this.config.firewalla.connection_timeout = parseInt(await this.ask('Connection timeout (seconds)', '30'));

        // Test connection
        const testConnection = await this.askYesNo('Test SSH connection now?', true);
        if (testConnection) {
            console.log('\\n🔍 Testing SSH connection...');
            const connectionOK = await this.testFirewallaConnection();

            if (!connectionOK) {
                const retry = await this.askYesNo('Connection failed. Reconfigure Firewalla settings?', true);
                if (retry) {
                    return await this.configureFirewalla();
                }
            }
        }
    }

    /**
     * Test SSH connection to Firewalla
     */
    async testFirewallaConnection() {
        return new Promise((resolve) => {
            const { host, user, port, ssh_key_path } = this.config.firewalla;

            const sshArgs = [
                '-o', 'ConnectTimeout=10',
                '-o', 'BatchMode=yes',
                '-o', 'StrictHostKeyChecking=no',
                '-p', port.toString(),
                '-i', ssh_key_path,
                `${user}@${host}`,
                'echo "Connection test successful"'
            ];

            const ssh = spawn('ssh', sshArgs);

            let output = '';
            ssh.stdout.on('data', (data) => output += data.toString());
            ssh.stderr.on('data', (data) => console.error(`SSH Error: ${data}`));

            ssh.on('close', (code) => {
                if (code === 0 && output.includes('Connection test successful')) {
                    console.log('✅ SSH connection successful!');
                    resolve(true);
                } else {
                    console.error('❌ SSH connection failed!');
                    console.error('   Please check:');
                    console.error('   - Hostname/IP address is correct');
                    console.error('   - SSH is enabled on Firewalla');
                    console.error('   - SSH key is properly configured');
                    console.error('   - Network connectivity');
                    resolve(false);
                }
            });
        });
    }

    /**
     * Configure email settings
     */
    async configureEmail() {
        console.log('\\n📧 Email Configuration');
        console.log('========================');

        this.config.email.from = await this.ask('From email address', 'admin@example.com');
        this.config.email.to = await this.ask('To email address (where to send reports)');

        this.config.email.smtp_server = await this.ask('SMTP server', 'localhost');
        this.config.email.smtp_port = parseInt(await this.ask('SMTP port', '25'));
        this.config.email.use_tls = await this.askYesNo('Use TLS/SSL?', false);

        const needsAuth = await this.askYesNo('Does SMTP server require authentication?', false);
        if (needsAuth) {
            this.config.email.username = await this.ask('SMTP username');
            this.config.email.password = await this.ask('SMTP password (will be stored in config file)');
        } else {
            this.config.email.username = null;
            this.config.email.password = null;
        }

        this.config.email.subject_prefix = await this.ask('Email subject prefix', '🔒 Security Digest');

        // Test email
        const testEmail = await this.askYesNo('Send test email now?', false);
        if (testEmail) {
            console.log('\\n📮 Sending test email...');
            await this.sendTestEmail();
        }
    }

    /**
     * Send test email
     */
    async sendTestEmail() {
        try {
            const nodemailer = require('nodemailer');

            const transporter = nodemailer.createTransporter({
                host: this.config.email.smtp_server,
                port: this.config.email.smtp_port,
                secure: this.config.email.use_tls,
                auth: this.config.email.username ? {
                    user: this.config.email.username,
                    pass: this.config.email.password
                } : undefined
            });

            const testMail = {
                from: this.config.email.from,
                to: this.config.email.to,
                subject: 'Firewalla Security Digest - Configuration Test',
                text: 'This is a test email from the Firewalla Security Digest setup wizard.\\n\\nIf you received this, your email configuration is working correctly!',
                html: `
                    <h2>🔒 Firewalla Security Digest</h2>
                    <p>This is a test email from the setup wizard.</p>
                    <p><strong>✅ Email configuration successful!</strong></p>
                    <p>You will receive daily security reports at this address.</p>
                `
            };

            await transporter.sendMail(testMail);
            console.log('✅ Test email sent successfully!');
            console.log(`📧 Check ${this.config.email.to} for the test message.`);

        } catch (error) {
            console.error('❌ Test email failed:', error.message);
            console.error('   Please verify your SMTP settings.');
        }
    }

    /**
     * Configure schedule and automation
     */
    async configureSchedule() {
        console.log('\\n⏰ Schedule Configuration');
        console.log('==========================');

        this.config.schedule.time = await this.ask('Daily digest time (HH:MM format)', '06:00');
        this.config.schedule.timezone = await this.ask('Timezone', 'America/Chicago');

        console.log('\\n📊 Resource Limits');
        this.config.resource_limits = {
            max_runtime_minutes: parseInt(await this.ask('Maximum runtime (minutes)', '5')),
            max_memory_mb: parseInt(await this.ask('Maximum memory usage (MB)', '100')),
            max_firewalla_ssh_seconds: parseInt(await this.ask('Maximum Firewalla SSH time (seconds)', '30')),
            max_ips_per_day: parseInt(await this.ask('Maximum IPs to scan per day', '50')),
            max_email_size_kb: parseInt(await this.ask('Maximum email size (KB)', '100'))
        };
    }

    /**
     * Configure optional integrations
     */
    async configureIntegrations() {
        console.log('\\n🔗 Optional Integrations');
        console.log('==========================');

        console.log('API keys for enhanced threat intelligence (optional):');

        const useVirusTotal = await this.askYesNo('Configure VirusTotal API?', false);
        if (useVirusTotal) {
            this.config.api_keys.virustotal = await this.ask('VirusTotal API key');
        }

        const useAbuseIPDB = await this.askYesNo('Configure AbuseIPDB API?', false);
        if (useAbuseIPDB) {
            this.config.api_keys.abuseipdb = await this.ask('AbuseIPDB API key');
        }

        console.log('\\n🏠 Home Location (for geographic analysis):');
        const configureLocation = await this.askYesNo('Configure home location?', false);
        if (configureLocation) {
            this.config.home_location = {
                latitude: parseFloat(await this.ask('Latitude', '41.8781')),
                longitude: parseFloat(await this.ask('Longitude', '-87.6298')),
                city: await this.ask('City', 'Chicago'),
                region: await this.ask('State/Region', 'Illinois'),
                country: await this.ask('Country', 'United States')
            };
        }
    }

    /**
     * Save configuration to file
     */
    async saveConfiguration() {
        console.log('\\n💾 Saving Configuration');
        console.log('=========================');

        const configDir = path.join(__dirname, '..', 'config');
        const configFile = path.join(configDir, 'settings.local.json');

        const finalConfig = {
            _note: 'LOCAL CONFIGURATION - This file is .gitignore\'d and contains real settings',
            _created: new Date().toISOString(),
            _created_by: 'setup-wizard',
            ...this.config
        };

        try {
            await fs.mkdir(configDir, { recursive: true });
            await fs.writeFile(configFile, JSON.stringify(finalConfig, null, 2));

            console.log('✅ Configuration saved successfully!');
            console.log(`📁 Config file: ${configFile}`);

            // Set secure permissions
            await fs.chmod(configFile, 0o600);
            console.log('🔒 File permissions set to 600 (owner read/write only)');

        } catch (error) {
            console.error('❌ Failed to save configuration:', error.message);
            throw error;
        }
    }

    /**
     * Optionally set up systemd service
     */
    async setupSystemdService() {
        console.log('\\n⚙️ Systemd Service Setup');
        console.log('==========================');

        const setupService = await this.askYesNo('Set up systemd service for automated daily execution?', true);
        if (!setupService) {
            console.log('⏭️ Skipping systemd service setup');
            return;
        }

        const projectDir = path.join(__dirname, '..');
        const digestScript = path.join(projectDir, 'digest.js');
        const [hour, minute] = this.config.schedule.time.split(':');

        const serviceContent = `[Unit]
Description=Firewalla Security Digest
After=network.target

[Service]
Type=oneshot
User=${process.env.USER}
WorkingDirectory=${projectDir}
ExecStart=/usr/bin/node ${digestScript}
Environment=NODE_ENV=production

[Install]
WantedBy=multi-user.target`;

        const timerContent = `[Unit]
Description=Run Firewalla Security Digest daily
Requires=firewalla-security-digest.service

[Timer]
OnCalendar=*-*-* ${hour}:${minute}:00
Persistent=true

[Install]
WantedBy=timers.target`;

        const serviceFile = '/etc/systemd/system/firewalla-security-digest.service';
        const timerFile = '/etc/systemd/system/firewalla-security-digest.timer';

        try {
            console.log('📝 Creating systemd service files...');

            // Create service file
            await this.runCommand(`echo '${serviceContent}' | sudo tee ${serviceFile}`);
            await this.runCommand(`echo '${timerContent}' | sudo tee ${timerFile}`);

            // Reload systemd and enable
            await this.runCommand('sudo systemctl daemon-reload');
            await this.runCommand('sudo systemctl enable firewalla-security-digest.timer');
            await this.runCommand('sudo systemctl start firewalla-security-digest.timer');

            console.log('✅ Systemd service configured successfully!');
            console.log(`⏰ Daily execution scheduled for ${this.config.schedule.time}`);
            console.log('\\nService commands:');
            console.log('  sudo systemctl status firewalla-security-digest.timer');
            console.log('  sudo systemctl start firewalla-security-digest.service  # Manual run');
            console.log('  sudo journalctl -u firewalla-security-digest.service   # View logs');

        } catch (error) {
            console.error('❌ Systemd setup failed:', error.message);
            console.log('💡 You can set up systemd manually later if needed');
        }
    }

    /**
     * Run shell command
     */
    async runCommand(command) {
        return new Promise((resolve, reject) => {
            const process = spawn('bash', ['-c', command], { stdio: 'pipe' });

            let output = '';
            process.stdout.on('data', (data) => output += data.toString());
            process.stderr.on('data', (data) => output += data.toString());

            process.on('close', (code) => {
                if (code === 0) {
                    resolve(output);
                } else {
                    reject(new Error(`Command failed: ${command}\\n${output}`));
                }
            });
        });
    }

    /**
     * Final summary and next steps
     */
    async showSummary() {
        console.log(`
🎉 Setup Complete!
==================

Your Firewalla Security Digest is now configured and ready to use.

Configuration Summary:
• Firewalla: ${this.config.firewalla.user}@${this.config.firewalla.host}:${this.config.firewalla.port}
• Email Reports: ${this.config.email.to}
• Schedule: Daily at ${this.config.schedule.time}
• Resource Limits: ${this.config.resource_limits.max_runtime_minutes}min runtime, ${this.config.resource_limits.max_memory_mb}MB memory

Next Steps:
1. Test the system: npm run start
2. View logs: sudo journalctl -u firewalla-security-digest.service
3. Edit config: edit config/settings.local.json

Enjoy your daily security insights! 🔒
`);
    }

    /**
     * Main setup workflow
     */
    async run() {
        try {
            await this.showWelcome();
            await this.configureFirewalla();
            await this.configureEmail();
            await this.configureSchedule();
            await this.configureIntegrations();
            await this.saveConfiguration();
            await this.setupSystemdService();
            await this.showSummary();

        } catch (error) {
            console.error('\\n💥 Setup failed:', error.message);
            process.exit(1);
        } finally {
            this.rl.close();
        }
    }
}

// Run setup wizard if called directly
if (require.main === module) {
    const wizard = new SetupWizard();
    wizard.run();
}

module.exports = SetupWizard;