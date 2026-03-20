if (!global.crypto) {
    global.crypto = require('crypto').webcrypto;
}

require('dotenv').config();
const express = require('express');
const { Sequelize } = require('sequelize');
const { fetchAllSecrets } = require('./azure-secrets');
const { setupRoutes } = require('./azure-services');

const app = express();
app.use(express.json());
const keyVaultName = process.env.KEY_VAULT_NAME;

app.get('/', (req, res) => {
    res.send('Welcome to the Azure Key Vault Simple Application!');
});

setupRoutes(app, keyVaultName);

async function startServer() {

    let port = 3000;

    let secrets = {};
    try {
        secrets = await fetchAllSecrets(keyVaultName) || {};
    } 
    catch (err) {
        console.error(`Failed to connect to Azure Key Vault!\n`);
        console.error(`Error: ${err.message}\n`);

        if (err.message.includes('CredentialUnavailableError') || err.message.includes('DefaultAzureCredential')) {
            console.error('Error Occurred');
        }
    }

    app.locals.fetchedSecrets = secrets;

    if (secrets['PORT']) {
        port = parseInt(secrets['PORT'], 10);
        console.log(`Successfully fetched port ${port} from Key Vault.`);
    } else {
        console.log(`Using default port ${port}...`);
    }

    const dbServer = secrets['DB-SERVER'];
    const dbUser = secrets['DB-USER'];
    const dbPass = secrets['DB-PASSWORD'];
    const dbName = secrets['DB-NAME'];
    const dbDialect = secrets['DB-DIALECT'];

    if (dbServer && dbUser && dbPass && dbName) {
        try {
            app.locals.sequelize = new Sequelize(dbName, dbUser, dbPass, {
                host: dbServer,
                dialect: dbDialect,
                logging: false
            });
            console.log(`Sequelize initialized for dialect '${dbDialect}'.`);
        } catch (err) {
            console.error(`Failed to initialize Sequelize: ${err.message}`);
        }
    }
    else {
        console.warn(`Missing required database credentials from Key Vault.`);
    }

    app.listen(port, () => {
        console.log(`App listening at http://localhost:${port}`);
        console.log(`Check Azure Connection: http://localhost:${port}/azure-service/check-vault-connection`);
        console.log(`All secrets: http://localhost:${port}/azure-service/secrets/values`);
        console.log(`Check DB connection:  http://localhost:${port}/azure-service/check-db-connection\n`);
    });
}

startServer();
