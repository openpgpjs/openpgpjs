/** @access public */

// OpenPGP.js - An OpenPGP implementation in javascript
// Copyright (C) 2022 Proton AG
//
// This library is free software; you can redistribute it and/or
// modify it under the terms of the GNU Lesser General Public
// License as published by the Free Software Foundation; either
// version 3.0 of the License, or (at your option) any later version.
//
// This library is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
// Lesser General Public License for more details.
//
// You should have received a copy of the GNU Lesser General Public
// License along with this library; if not, write to the Free Software
// Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA

import { getRandomBytes } from '../crypto/index.js';
import { concatUint8Array } from '../util.ts';
import { writeHeader } from './packet.js';
import enums from '../enums.ts';

/**
 * Implementation of the Padding Packet
 *
 * {@link https://datatracker.ietf.org/doc/html/draft-ietf-openpgp-crypto-refresh#name-padding-packet-tag-21}:
 * Padding Packet
 */
class PaddingPacket {
  static get tag() {
    return enums.packet.padding;
  }

  constructor() {
    this.padding = null;
  }

  /**
   * Read a padding packet
   * @param {Uint8Array | ReadableStream<Uint8Array>} bytes
   */
  read(bytes) { // eslint-disable-line @typescript-eslint/no-unused-vars
    // Padding packets are ignored, so this function is never called.
  }

  /**
   * Write the padding packet
   * @returns {Uint8Array} The padding packet.
   */
  write() {
    return this.padding;
  }

  /**
   * Create random padding.
   * @param {Number} length - The length of padding to be generated.
   * @throws {Error} if padding generation was not successful
   * @async needed to avoid breaking change until next major release
   */
  // eslint-disable-next-line @typescript-eslint/require-await
  async createPadding(length) {
    this.padding = getRandomBytes(length);
  }
}

export default PaddingPacket;

// Packet header sizes the OpenPGP length encoding can produce: one tag octet
// plus one, two or five length octets (RFC 9580 §4.2.1).
const PACKET_HEADER_SIZES = [2, 3, 6];

// Web Crypto `getRandomValues` rejects requests over 65536 bytes.
const MAX_RANDOM_BYTES_PER_CALL = 65536;

/**
 * Create a serialized padding packet such that `dataLength` plus the packet's
 * size is a multiple of `blockSize`.
 * @param {Number} dataLength - Length in bytes of the data to be padded
 * @param {Number} blockSize - Multiple to pad `dataLength` up to
 * @returns {Uint8Array} The serialized padding packet, or an empty array if `dataLength` is already a multiple of `blockSize`.
 */
export function createPaddingPacketBytes(dataLength, blockSize) {
  if (dataLength % blockSize === 0) {
    return new Uint8Array();
  }
  // A packet total that no header+body split can represent is skipped by adding another `blockSize`.
  let packetSize = (blockSize - dataLength % blockSize) % blockSize;
  let bodyLength;
  while (bodyLength === undefined) {
    bodyLength = PACKET_HEADER_SIZES
      .map(headerSize => packetSize - headerSize)
      .find(length => length >= 0 && writeHeader(enums.packet.padding, length).length + length === packetSize);
    if (bodyLength === undefined) {
      packetSize += blockSize;
    }
  }

  const body = new Uint8Array(bodyLength);
  for (let offset = 0; offset < bodyLength; offset += MAX_RANDOM_BYTES_PER_CALL) {
    body.set(getRandomBytes(Math.min(MAX_RANDOM_BYTES_PER_CALL, bodyLength - offset)), offset);
  }
  return concatUint8Array([writeHeader(enums.packet.padding, bodyLength), body]);
}
