/**
 * Universal Scenario Fixture Registry (browser + Node ESM compatible).
 * Generated catalog is kept strictly synchronized with fixtures/*.json via scripts/sync-docs.mjs.
 */

import { FIXTURES } from './catalog.mjs';

export const FIXTURE_IDS = Object.keys(FIXTURES);

/**
 * Lists fixture metadata entries.
 */
export function listFixtures() {
  return FIXTURE_IDS.map((id) => ({
    id,
    title: FIXTURES[id].title,
    description: FIXTURES[id].description,
    serviceName: FIXTURES[id].serviceName,
    candidateVersion: FIXTURES[id].candidateVersion,
  }));
}

/**
 * Returns a fresh deep clone of a fixture bundle by id.
 * @param {string} id
 */
export function getFixture(id) {
  const found = FIXTURES[id];
  if (!found) {
    throw new Error(`Unknown fixture "${id}". Available: ${FIXTURE_IDS.join(', ')}`);
  }
  return structuredClone(found);
}
