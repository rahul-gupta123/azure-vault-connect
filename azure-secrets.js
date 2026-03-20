const { ClientSecretCredential } = require('@azure/identity');
const { SecretClient } = require('@azure/keyvault-secrets');

function getSecretClient(keyVaultName) {
    const KVUri = `https://${keyVaultName}.vault.azure.net`;

    const tenantId = process.env.AZURE_TENANT_ID;
    const clientId = process.env.AZURE_CLIENT_ID;
    const clientSecret = process.env.AZURE_CLIENT_SECRET;

    if (!tenantId || !clientId || !clientSecret) {
        throw new Error('Missing required Azure credentials: AZURE_TENANT_ID, AZURE_CLIENT_ID, or AZURE_CLIENT_SECRET');
    }

    const credential = new ClientSecretCredential(tenantId, clientId, clientSecret);

    return new SecretClient(KVUri, credential);
}

async function fetchAllSecrets(keyVaultName) {
    if (!keyVaultName) {
        console.warn('KEY_VAULT_NAME is not set in environment variables. Cannot connect to Key Vault.');
        return null;
    }

    const KVUri = `https://${keyVaultName}.vault.azure.net`;
    
    let client;
    try {
        client = getSecretClient(keyVaultName);
    } catch (error) {
        console.error('\nFailed to initialize Secret Client!');
        console.error('Error:', error.message);
        return null;
    }

    const secretNames = [];
    try {
        for await (const secretProperties of client.listPropertiesOfSecrets()) {
            if (secretProperties.enabled) {
                secretNames.push(secretProperties.name);
            }
        }
    } catch (error) {
        console.error('\nFailed to connect to Azure Key Vault!');
        console.error('\nError Details:');
        console.error('- Type:', error.code || error.name);
        console.error('- Message:', error.message);
        console.error('\nTroubleshooting:');
        
        if (error.message.includes('ENOTFOUND') || error.message.includes('getaddrinfo')) {
            console.error('DNS Error: Cannot resolve vault hostname');
            console.error('Check: Is KEY_VAULT_NAME correct? Does the vault exist in Azure?');
        } else if (error.message.includes('401') || error.message.includes('Unauthorized')) {
            console.error('Authentication Failed');
            console.error('Check: Are your AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, and AZURE_TENANT_ID valid?');
        } else if (error.message.includes('403') || error.message.includes('Forbidden')) {
            console.error('Access Denied');
            console.error('Fix: Assign "Key Vault Secrets User" role to this app in Azure Portal');
        }
        
        console.error('\nFull Error:', error);
        return {};
    }

    if (secretNames.length === 0) {
        return {};
    }

    const results = await Promise.allSettled(
        secretNames.map(name => client.getSecret(name))
    );

    const secrets = {};
    let successCount = 0;
    let failCount = 0;

    results.forEach((result, index) => {
        if (result.status === 'fulfilled') {
            secrets[secretNames[index]] = result.value.value;
            successCount++;
        } else {
            failCount++;
        }
    });

    return secrets;
}

async function addSecret(keyVaultName, secretName, secretValue) {
    if (!keyVaultName) {
        throw new Error('KEY_VAULT_NAME is required');
    }

    if (!secretName || !secretValue) {
        throw new Error('Secret name and value are required');
    }

    try {
        const client = getSecretClient(keyVaultName);
        const result = await client.setSecret(secretName, secretValue);
        return result;
    } catch (error) {
        console.error(`\nFailed to add secret '${secretName}'`);
        console.error('   Error:', error.message);

        if (error.message.includes('403') || error.message.includes('Forbidden')) {
            console.error('Fix: Assign "Key Vault Secrets Officer" role to this app in Azure Portal > Key Vault > Access control (IAM)');
        } else if (error.message.includes('401') || error.message.includes('Unauthorized')) {
            console.error('Fix: Check your Azure credentials (AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, AZURE_TENANT_ID)');
        } else if (error.message.includes('409') || error.message.includes('Conflict')) {
            console.error('Info: Secret already exists. It will be updated with the new value.');
        }

        throw error;
    }
}

async function updateSecret(keyVaultName, secretName, secretValue) {
    if (!keyVaultName) {
        throw new Error('KEY_VAULT_NAME is required');
    }

    if (!secretName || !secretValue) {
        throw new Error('Secret name and value are required');
    }

    try {
        const client = getSecretClient(keyVaultName);
        
        // Check if secret exists
        try {
            await client.getSecret(secretName);
        } catch (error) {
            if (error.message.includes('404') || error.message.includes('Not Found')) {
                throw new Error(`Secret '${secretName}' does not exist. Use addSecret to create a new secret.`);
            }
            throw error;
        }

        const result = await client.setSecret(secretName, secretValue);
        return result;
    } catch (error) {
        console.error(`\nFailed to update secret '${secretName}'`);
        console.error('   Error:', error.message);

        if (error.message.includes('403') || error.message.includes('Forbidden')) {
            console.error('Fix: Assign "Key Vault Secrets Officer" role to this app in Azure Portal > Key Vault > Access control (IAM)');
        } else if (error.message.includes('401') || error.message.includes('Unauthorized')) {
            console.error('Fix: Check your Azure credentials (AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, AZURE_TENANT_ID)');
        }

        throw error;
    }
}

async function deleteSecret(keyVaultName, secretName) {
    if (!keyVaultName) {
        throw new Error('KEY_VAULT_NAME is required');
    }

    if (!secretName) {
        throw new Error('Secret name is required');
    }

    try {
        const client = getSecretClient(keyVaultName);
        const deletePoller = await client.beginDeleteSecret(secretName);
        const deletedSecret = await deletePoller.pollUntilDone();

        return deletedSecret;
    } catch (error) {
        console.error(`\nFailed to delete secret '${secretName}'`);
        console.error('   Error:', error.message);

        if (error.message.includes('403') || error.message.includes('Forbidden')) {
            console.error('Fix: Assign "Key Vault Secrets Officer" role to this app in Azure Portal > Key Vault > Access control (IAM)');
        } else if (error.message.includes('401') || error.message.includes('Unauthorized')) {
            console.error('Fix: Check your Azure credentials (AZURE_CLIENT_ID, AZURE_CLIENT_SECRET, AZURE_TENANT_ID)');
        } else if (error.message.includes('404') || error.message.includes('Not Found')) {
            console.error('Info: Secret does not exist or has already been deleted');
        }

        throw error;
    }
}

module.exports = {
    fetchAllSecrets,
    getSecretClient,
    addSecret,
    updateSecret,
    deleteSecret
};
