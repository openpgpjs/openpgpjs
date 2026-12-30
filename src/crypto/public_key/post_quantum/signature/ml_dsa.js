/** @access private */

import enums from '../../../../enums.ts';
import { equalsUint8Array } from '../../../../util.ts';
import { getRandomBytes } from '../../../random.js';

export async function generate(algo) {
  switch (algo) {
    case enums.publicKey.mldsa65Ed25519:
    case enums.publicKey.mldsa87Ed448: {
      const mldsaSeed = getRandomBytes(32);
      const { mldsaSecretKey, mldsaPublicKey } = await expandSecretSeed(algo, mldsaSeed);

      return { mldsaSeed, mldsaSecretKey, mldsaPublicKey };
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

/**
 * Expand ML-DSA secret seed and retrieve the secret and public key material
 * @param {module:enums.publicKey} algo - Public key algorithm
 * @param {Uint8Array} seed - secret seed to expand
 * @returns {Promise<{ mldsaPublicKey: Uint8Array, mldsaSecretKey: Uint8Array }>}
 * @private
 */
export async function expandSecretSeed(algo, seed) {
  switch (algo) {
    case enums.publicKey.mldsa65Ed25519: {
      const { ml_dsa65 } = await import('../noble_post_quantum.ts');
      const { secretKey: mldsaSecretKey, publicKey: mldsaPublicKey } = ml_dsa65.keygen(seed);

      return { mldsaSecretKey, mldsaPublicKey };
    }
    case enums.publicKey.mldsa87Ed448: {
      const { ml_dsa87 } = await import('../noble_post_quantum.ts');
      const { secretKey: mldsaSecretKey, publicKey: mldsaPublicKey } = ml_dsa87.keygen(seed);

      return { mldsaSecretKey, mldsaPublicKey };
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

export async function sign(algo, mldsaSecretKey, dataDigest) {
  switch (algo) {
    case enums.publicKey.mldsa65Ed25519: {
      const { ml_dsa65 } = await import('../noble_post_quantum.ts');
      const mldsaSignature = ml_dsa65.sign(dataDigest, mldsaSecretKey);
      return { mldsaSignature };
    }
    case enums.publicKey.mldsa87Ed448: {
      const { ml_dsa87 } = await import('../noble_post_quantum.ts');
      const mldsaSignature = ml_dsa87.sign(dataDigest, mldsaSecretKey);
      return { mldsaSignature };
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

export async function verify(algo, mldsaPublicKey, dataDigest, mldsaSignature) {
  switch (algo) {
    case enums.publicKey.mldsa65Ed25519: {
      const { ml_dsa65 } = await import('../noble_post_quantum.ts');
      return ml_dsa65.verify(mldsaSignature, dataDigest, mldsaPublicKey);
    }
    case enums.publicKey.mldsa87Ed448: {
      const { ml_dsa87 } = await import('../noble_post_quantum.ts');
      return ml_dsa87.verify(mldsaSignature, dataDigest, mldsaPublicKey);
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}

export async function validateParams(algo, mldsaPublicKey, mldsaSeed) {
  switch (algo) {
    case enums.publicKey.mldsa65Ed25519:
    case enums.publicKey.mldsa87Ed448: {
      const { mldsaPublicKey: expectedPublicKey } = await expandSecretSeed(algo, mldsaSeed);
      return equalsUint8Array(mldsaPublicKey, expectedPublicKey);
    }
    default:
      throw new Error('Unsupported signature algorithm');
  }
}
