/** @access private */

import enums from '../../../../enums.ts';
import { equalsUint8Array } from '../../../../util.ts';
import { getRandomBytes } from '../../../random.js';

export async function generate(algo) {
  switch (algo) {
    case enums.publicKey.mlkem768X25519:
    case enums.publicKey.mlkem1024X448: {
      const mlkemSeed = getRandomBytes(64);
      const { mlkemSecretKey, mlkemPublicKey } = await expandSecretSeed(algo, mlkemSeed);

      return { mlkemSeed, mlkemSecretKey, mlkemPublicKey };
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

/**
 * Expand ML-KEM secret seed and retrieve the secret and public key material
 * @param {module:enums.publicKey} algo - Public key algorithm
 * @param {Uint8Array} seed - secret seed to expand
 * @returns {Promise<{ mlkemPublicKey: Uint8Array, mlkemSecretKey: Uint8Array }>}
 * @private
 */
export async function expandSecretSeed(algo, seed) {
  switch (algo) {
    case enums.publicKey.mlkem768X25519: {
      const { ml_kem768 } = await import('../noble_post_quantum.ts');
      const { publicKey: encapsulationKey, secretKey: decapsulationKey } = ml_kem768.keygen(seed);

      return { mlkemPublicKey: encapsulationKey, mlkemSecretKey: decapsulationKey };
    }
    case enums.publicKey.mlkem1024X448: {
      const { ml_kem1024 } = await import('../noble_post_quantum.ts');
      const { publicKey: encapsulationKey, secretKey: decapsulationKey } = ml_kem1024.keygen(seed);

      return { mlkemPublicKey: encapsulationKey, mlkemSecretKey: decapsulationKey };
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

export async function encaps(algo, mlkemRecipientPublicKey) {
  switch (algo) {
    case enums.publicKey.mlkem768X25519: {
      const { ml_kem768 } = await import('../noble_post_quantum.ts');
      const { cipherText: mlkemCipherText, sharedSecret: mlkemKeyShare } = ml_kem768.encapsulate(mlkemRecipientPublicKey);

      return { mlkemCipherText, mlkemKeyShare };
    }
    case enums.publicKey.mlkem1024X448: {
      const { ml_kem1024 } = await import('../noble_post_quantum.ts');
      const { cipherText: mlkemCipherText, sharedSecret: mlkemKeyShare } = ml_kem1024.encapsulate(mlkemRecipientPublicKey);

      return { mlkemCipherText, mlkemKeyShare };
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

export async function decaps(algo, mlkemCipherText, mlkemSecretKey) {
  switch (algo) {
    case enums.publicKey.mlkem768X25519: {
      const { ml_kem768 } = await import('../noble_post_quantum.ts');
      const mlkemKeyShare = ml_kem768.decapsulate(mlkemCipherText, mlkemSecretKey);

      return mlkemKeyShare;
    }
    case enums.publicKey.mlkem1024X448: {
      const { ml_kem1024 } = await import('../noble_post_quantum.ts');
      const mlkemKeyShare = ml_kem1024.decapsulate(mlkemCipherText, mlkemSecretKey);

      return mlkemKeyShare;
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}

export async function validateParams(algo, mlkemPublicKey, mlkemSeed) {
  switch (algo) {
    case enums.publicKey.mlkem768X25519:
    case enums.publicKey.mlkem1024X448: {
      const { mlkemPublicKey: expectedPublicKey } = await expandSecretSeed(algo, mlkemSeed);
      return equalsUint8Array(mlkemPublicKey, expectedPublicKey);
    }
    default:
      throw new Error('Unsupported KEM algorithm');
  }
}
