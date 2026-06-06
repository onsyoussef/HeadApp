const crypto = require('crypto');

function getEncryptionKey() {
  const raw = String(process.env.ENCRYPTION_KEY || '').trim();
  const key = Buffer.from(raw, 'hex');
  if (key.length !== 32) {
    throw new Error('ENCRYPTION_KEY invalide: clé hex de 32 bytes requise.');
  }
  return key;
}

function getHmacKey() {
  const raw = String(process.env.HMAC_KEY || '').trim();
  if (!raw) {
    throw new Error('HMAC_KEY manquante.');
  }
  return raw;
}

function encrypt(text) {
  if (text == null) return null;
  const plain = String(text);
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', getEncryptionKey(), iv);
  const encrypted = Buffer.concat([cipher.update(plain, 'utf8'), cipher.final()]);
  const authTag = cipher.getAuthTag();
  return `${iv.toString('hex')}:${authTag.toString('hex')}:${encrypted.toString('hex')}`;
}

function decrypt(payload) {
  if (payload == null) return null;
  const raw = String(payload);
  const parts = raw.split(':');
  if (parts.length !== 3) {
    return payload;
  }
  const [ivHex, authTagHex, encryptedHex] = parts;
  try {
    const iv = Buffer.from(ivHex, 'hex');
    const authTag = Buffer.from(authTagHex, 'hex');
    const encrypted = Buffer.from(encryptedHex, 'hex');
    const decipher = crypto.createDecipheriv('aes-256-gcm', getEncryptionKey(), iv);
    decipher.setAuthTag(authTag);
    const decrypted = Buffer.concat([decipher.update(encrypted), decipher.final()]);
    return decrypted.toString('utf8');
  } catch (err) {
    console.warn('[CRYPTO] Échec déchiffrement (vérifier ENCRYPTION_KEY sur Render):', err.message);
    return payload;
  }
}

function hashEmail(email) {
  const normalized = String(email || '').trim().toLowerCase();
  return crypto.createHmac('sha256', getHmacKey()).update(normalized).digest('hex');
}

function decryptPatient(p) {
  if (!p) return null;
  return {
    id: p._id,
    fullName: decrypt(p.fullName),
    email: decrypt(p.email),
    country: decrypt(p.country),
    addressExact: decrypt(p.addressExact),
    phone: decrypt(p.phone),
    createdAt: p.createdAt,
    updatedAt: p.updatedAt,
    role: p.role,
  };
}

function decryptDoctor(d) {
  if (!d) return null;
  return {
    id: d._id,
    fullName: decrypt(d.fullName),
    specialty: d.specialty,
    governorate: decrypt(d.governorate),
    address: decrypt(d.address),
    email: decrypt(d.email),
    phone: decrypt(d.phone),
    orderNumber: d.orderNumber || null,
    country: decrypt(d.country),
    verificationStatus: d.verificationStatus || 'pending',
    createdAt: d.createdAt,
    updatedAt: d.updatedAt,
    role: d.role,
  };
}

module.exports = {
  encrypt,
  decrypt,
  hashEmail,
  decryptPatient,
  decryptDoctor,
};
