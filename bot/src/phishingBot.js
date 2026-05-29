const { ActivityHandler, CardFactory } = require('botbuilder');
const axios = require('axios');

class PhishingBot extends ActivityHandler {
    constructor() {
        super();

        this.backendUrl = process.env.BACKEND_URL || 'http://localhost:8080';

        this.onMessage(async (context, next) => {
            const message = context.activity.text;
            const sender = context.activity.from;

            if (!message || message.trim().length === 0) {
                await context.sendActivity('Please send a message to analyse for phishing.');
                await next();
                return;
            }

            // Handle commands
            if (message.toLowerCase().startsWith('/scan ')) {
                const textToScan = message.substring(6).trim();
                await this.analyseMessage(context, textToScan, sender);
            } else if (message.toLowerCase() === '/help') {
                await this.sendHelpCard(context);
            } else {
                // Auto-analyse all messages
                await this.analyseMessage(context, message, sender);
            }

            await next();
        });

        this.onMembersAdded(async (context, next) => {
            for (const member of context.activity.membersAdded) {
                if (member.id !== context.activity.recipient.id) {
                    await this.sendHelpCard(context);
                }
            }
            await next();
        });
    }

    async analyseMessage(context, message, sender) {
        await context.sendActivity('🔍 Analysing message for phishing indicators...');

        try {
            const response = await axios.post(`${this.backendUrl}/api/analyse`, {
                message: message,
                senderEmail: sender.email || null,
                senderName: sender.name || null
            });

            const result = response.data;
            await this.sendResultCard(context, result, message);
        } catch (error) {
            console.error('Backend analysis failed:', error.message);
            await context.sendActivity(
                '⚠️ Unable to reach the analysis service. Please try again later.'
            );
        }
    }

    async sendResultCard(context, result, originalMessage) {
        const riskEmoji = this.getRiskEmoji(result.riskLevel);
        const statusColor = result.isPhishing ? 'attention' : 'good';

        const card = CardFactory.adaptiveCard({
            type: 'AdaptiveCard',
            $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
            version: '1.4',
            body: [
                {
                    type: 'TextBlock',
                    text: `${riskEmoji} Phishing Analysis Result`,
                    weight: 'Bolder',
                    size: 'Large'
                },
                {
                    type: 'ColumnSet',
                    columns: [
                        {
                            type: 'Column',
                            width: 'auto',
                            items: [{
                                type: 'TextBlock',
                                text: `Risk Score: **${result.riskScore}/100**`,
                                color: statusColor
                            }]
                        },
                        {
                            type: 'Column',
                            width: 'auto',
                            items: [{
                                type: 'TextBlock',
                                text: `Level: **${result.riskLevel}**`,
                                color: statusColor
                            }]
                        }
                    ]
                },
                {
                    type: 'TextBlock',
                    text: `**Verdict:** ${result.isPhishing ? '🚨 Likely Phishing' : '✅ Appears Safe'}`,
                    wrap: true
                },
                {
                    type: 'TextBlock',
                    text: '---'
                },
                {
                    type: 'TextBlock',
                    text: '**AI Explanation:**',
                    weight: 'Bolder'
                },
                {
                    type: 'TextBlock',
                    text: result.explanation,
                    wrap: true
                }
            ]
        });

        // Add indicators if present
        if (result.indicators && result.indicators.length > 0) {
            card.content.body.push({
                type: 'TextBlock',
                text: '---'
            });
            card.content.body.push({
                type: 'TextBlock',
                text: '**Indicators Found:**',
                weight: 'Bolder'
            });
            result.indicators.forEach(indicator => {
                card.content.body.push({
                    type: 'TextBlock',
                    text: `• ${indicator}`,
                    wrap: true
                });
            });
        }

        // Add URL results if present
        if (result.urlResults && result.urlResults.length > 0) {
            card.content.body.push({
                type: 'TextBlock',
                text: '---'
            });
            card.content.body.push({
                type: 'TextBlock',
                text: '**URL Scan Results:**',
                weight: 'Bolder'
            });
            result.urlResults.forEach(urlResult => {
                const icon = urlResult.isSuspicious ? '🔴' : '🟢';
                card.content.body.push({
                    type: 'TextBlock',
                    text: `${icon} ${urlResult.url} — ${urlResult.reason}`,
                    wrap: true
                });
            });
        }

        await context.sendActivity({ attachments: [card] });
    }

    async sendHelpCard(context) {
        const card = CardFactory.adaptiveCard({
            type: 'AdaptiveCard',
            $schema: 'http://adaptivecards.io/schemas/adaptive-card.json',
            version: '1.4',
            body: [
                {
                    type: 'TextBlock',
                    text: '🛡️ Phishing Detection Bot',
                    weight: 'Bolder',
                    size: 'Large'
                },
                {
                    type: 'TextBlock',
                    text: 'I analyse messages for phishing indicators and explain the risks.',
                    wrap: true
                },
                {
                    type: 'TextBlock',
                    text: '**Commands:**',
                    weight: 'Bolder'
                },
                {
                    type: 'TextBlock',
                    text: '• Send any message — I will auto-analyse it\n• `/scan <text>` — Analyse specific text\n• `/help` — Show this help card',
                    wrap: true
                },
                {
                    type: 'TextBlock',
                    text: '**What I check:**',
                    weight: 'Bolder'
                },
                {
                    type: 'TextBlock',
                    text: '• Urgency language\n• Credential requests\n• Suspicious URLs\n• Sender spoofing\n• Lookalike domains',
                    wrap: true
                }
            ]
        });

        await context.sendActivity({ attachments: [card] });
    }

    getRiskEmoji(level) {
        switch (level) {
            case 'CRITICAL': return '🔴';
            case 'HIGH': return '🟠';
            case 'MEDIUM': return '🟡';
            case 'LOW': return '🟢';
            default: return '⚪';
        }
    }
}

module.exports = { PhishingBot };
