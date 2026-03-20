const express = require('express');
const { addSecret, updateSecret, deleteSecret } = require('./azure-secrets');
const { getSecretClient } = require('./azure-secrets');

function setupRoutes(app, keyVaultName) {
    const router = express.Router();

    router.get('/check-vault-connection', async (req, res) => {
        try {
            if (!keyVaultName) {
                return res.status(500).json({
                    status: 'error',
                    message: 'KEY_VAULT_NAME is not set in environment variables'
                });
            }

            const client = getSecretClient(keyVaultName);
            const KVUri = `https://${keyVaultName}.vault.azure.net`;

            const secretsList = [];
            for await (const secretProperties of client.listPropertiesOfSecrets()) {
                if (secretProperties.enabled) {
                    secretsList.push(secretProperties.name);
                }
            }

            res.json({
                status: 'success',
                message: 'Successfully connected to Azure Key Vault',
                keyVault: KVUri,
                secretCount: secretsList.length,
                secrets: secretsList
            });
        } catch (error) {
            console.error('Vault connection check failed:', error);

            let errorType = 'Unknown Error';
            if (error.message.includes('ENOTFOUND') || error.message.includes('getaddrinfo')) {
                errorType = 'DNS Error - Vault not found';
            } else if (error.message.includes('401') || error.message.includes('Unauthorized')) {
                errorType = 'Authentication Failed';
            } else if (error.message.includes('403') || error.message.includes('Forbidden')) {
                errorType = 'Access Denied - Check RBAC permissions';
            }

            res.status(500).json({
                status: 'error',
                message: 'Unable to connect to Azure Key Vault',
                errorType: errorType,
                details: error.message,
                keyVault: `https://${keyVaultName}.vault.azure.net`
            });
        }
    });

    router.get('/check-db-connection', async (req, res) => {
        try {
            if (!app.locals.sequelize) {
                return res.status(500).json({
                    status: 'error',
                    message: 'Database connection not initialized. Check Key Vault secrets: DB-HOST, DB-USER, DB-PASS, DB-NAME.'
                });
            }

            await app.locals.sequelize.authenticate();
            res.json({
                status: 'success',
                message: 'Database connection has been established successfully.'
            });
        } catch (error) {
            console.error('Database connection failed:', error);
            res.status(500).json({
                status: 'error',
                message: 'Unable to connect to the database',
                details: error.message
            });
        }
    });

    router.get('/secrets', (req, res) => {
        const fetchedSecrets = app.locals.fetchedSecrets || {};
        const secretStatus = {};
        for (const [key, value] of Object.entries(fetchedSecrets)) {
            secretStatus[key] = value ? '✅ Fetched' : '❌ Missing';
        }
        res.json({
            keyVault: `https://${keyVaultName}.vault.azure.net`,
            totalSecrets: Object.keys(fetchedSecrets).length,
            secrets: secretStatus
        });
    });

    router.get('/secrets/values', (req, res) => {
        const fetchedSecrets = app.locals.fetchedSecrets || {};
        res.json({
            keyVault: `https://${keyVaultName}.vault.azure.net`,
            totalSecrets: Object.keys(fetchedSecrets).length,
            secrets: fetchedSecrets
        });
    });

    router.post('/add-secret', async (req, res) => {
        try {
            const { secretName, secretValue } = req.body;

            // Validate input
            if (!secretName || !secretValue) {
                return res.status(400).json({
                    status: 'error',
                    message: 'Missing required fields',
                    details: 'Both "secretName" and "secretValue" are required'
                });
            }

            if (!keyVaultName) {
                return res.status(500).json({
                    status: 'error',
                    message: 'KEY_VAULT_NAME is not set in environment variables'
                });
            }

            // Add the secret
            const result = await addSecret(keyVaultName, secretName, secretValue);

            res.status(201).json({
                status: 'success',
                message: `Secret '${secretName}' added successfully`,
                secretId: result.id,
                version: result.properties.version
            });
        } catch (error) {
            console.error('Failed to add secret:', error.message);

            let statusCode = 500;
            let errorType = 'Internal Server Error';

            if (error.message.includes('403') || error.message.includes('Forbidden')) {
                statusCode = 403;
                errorType = 'Access Denied - Insufficient permissions';
            } else if (error.message.includes('401') || error.message.includes('Unauthorized')) {
                statusCode = 401;
                errorType = 'Authentication Failed';
            } else if (error.message.includes('required')) {
                statusCode = 400;
                errorType = 'Bad Request';
            }

            res.status(statusCode).json({
                status: 'error',
                message: 'Failed to add secret',
                errorType: errorType,
                details: error.message
            });
        }
    });

    router.put('/update-secret', async (req, res) => {
        try {
            const { secretName, secretValue } = req.body;

            // Validate input
            if (!secretName || !secretValue) {
                return res.status(400).json({
                    status: 'error',
                    message: 'Missing required fields',
                    details: 'Both "secretName" and "secretValue" are required'
                });
            }

            if (!keyVaultName) {
                return res.status(500).json({
                    status: 'error',
                    message: 'KEY_VAULT_NAME is not set in environment variables'
                });
            }

            // Update the secret
            const result = await updateSecret(keyVaultName, secretName, secretValue);

            res.json({
                status: 'success',
                message: `Secret '${secretName}' updated successfully`,
                secretId: result.id,
                version: result.properties.version
            });
        } catch (error) {
            console.error('Failed to update secret:', error.message);

            let statusCode = 500;
            let errorType = 'Internal Server Error';

            if (error.message.includes('403') || error.message.includes('Forbidden')) {
                statusCode = 403;
                errorType = 'Access Denied - Insufficient permissions';
            } else if (error.message.includes('401') || error.message.includes('Unauthorized')) {
                statusCode = 401;
                errorType = 'Authentication Failed';
            } else if (error.message.includes('does not exist')) {
                statusCode = 404;
                errorType = 'Secret Not Found';
            } else if (error.message.includes('required')) {
                statusCode = 400;
                errorType = 'Bad Request';
            }

            res.status(statusCode).json({
                status: 'error',
                message: 'Failed to update secret',
                errorType: errorType,
                details: error.message
            });
        }
    });

    router.delete('/delete-secret/:secretName', async (req, res) => {
        try {
            const { secretName } = req.params;

            // Validate input
            if (!secretName) {
                return res.status(400).json({
                    status: 'error',
                    message: 'Missing required parameter',
                    details: 'Secret name is required in the URL path'
                });
            }

            if (!keyVaultName) {
                return res.status(500).json({
                    status: 'error',
                    message: 'KEY_VAULT_NAME is not set in environment variables'
                });
            }

            // Delete the secret
            const result = await deleteSecret(keyVaultName, secretName);

            res.json({
                status: 'success',
                message: `Secret '${secretName}' deleted successfully`,
                secretId: result.properties.id,
                deletedDate: result.properties.deletedDate
            });
        } catch (error) {
            console.error('Failed to delete secret:', error.message);

            let statusCode = 500;
            let errorType = 'Internal Server Error';

            if (error.message.includes('403') || error.message.includes('Forbidden')) {
                statusCode = 403;
                errorType = 'Access Denied - Insufficient permissions';
            } else if (error.message.includes('401') || error.message.includes('Unauthorized')) {
                statusCode = 401;
                errorType = 'Authentication Failed';
            } else if (error.message.includes('404') || error.message.includes('Not Found')) {
                statusCode = 404;
                errorType = 'Secret Not Found';
            } else if (error.message.includes('required')) {
                statusCode = 400;
                errorType = 'Bad Request';
            }

            res.status(statusCode).json({
                status: 'error',
                message: 'Failed to delete secret',
                errorType: errorType,
                details: error.message
            });
        }
    });

    app.use('/azure-service', router);
}

module.exports = { setupRoutes };
