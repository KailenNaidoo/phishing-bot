require('dotenv').config();

const restify = require('restify');
const {
    CloudAdapter,
    ConfigurationBotFrameworkAuthentication
} = require('botbuilder');
const { PhishingBot } = require('./phishingBot');

const server = restify.createServer();
server.use(restify.plugins.bodyParser());

const botFrameworkAuthentication = new ConfigurationBotFrameworkAuthentication({
    MicrosoftAppId: process.env.MICROSOFT_APP_ID,
    MicrosoftAppPassword: process.env.MICROSOFT_APP_PASSWORD
});

const adapter = new CloudAdapter(botFrameworkAuthentication);

// Error handler
adapter.onTurnError = async (context, error) => {
    console.error(`[onTurnError] ${error.message}`);
    await context.sendActivity('An error occurred while processing your message. Please try again.');
};

const bot = new PhishingBot();

server.post('/api/messages', async (req, res) => {
    await adapter.process(req, res, (context) => bot.run(context));
});

const port = process.env.PORT || 3978;
server.listen(port, () => {
    console.log(`Bot server listening on port ${port}`);
    console.log(`Endpoint: http://localhost:${port}/api/messages`);
});
