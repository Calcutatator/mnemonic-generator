import { createAgent } from '@lucid-agents/core';
import { http } from '@lucid-agents/http';
import { createAgentApp } from '@lucid-agents/hono';
import { payments, paymentsFromEnv } from '@lucid-agents/payments';
import { z } from 'zod';
import { randomBytes } from 'crypto';

const agent = await createAgent({
  name: 'mnemonic-generator',
  version: '1.0.0',
  description: 'Generate secure BIP39 mnemonic phrases for cryptocurrency wallets',
})
  .use(http())
  .use(payments({ config: paymentsFromEnv() }))
  .build();

const { app, addEntrypoint } = await createAgentApp(agent);

// BIP39 English wordlist (2048 words)
const BIP39_WORDLIST = await (async () => {
  const response = await fetch('https://raw.githubusercontent.com/bitcoin/bips/master/bip-0039/english.txt');
  const text = await response.text();
  return text.trim().split('\n');
})();

// Generate entropy and convert to mnemonic
function generateMnemonic(wordCount: number = 12): string {
  // Word count to entropy bits mapping
  const entropyBits = {
    12: 128,
    15: 160,
    18: 192,
    21: 224,
    24: 256
  }[wordCount];
  
  if (!entropyBits) throw new Error('Invalid word count');
  
  // Generate random entropy
  const entropy = randomBytes(entropyBits / 8);
  
  // Convert entropy to binary string
  let bits = '';
  for (const byte of entropy) {
    bits += byte.toString(2).padStart(8, '0');
  }
  
  // Add checksum
  const hash = require('crypto').createHash('sha256').update(entropy).digest();
  const checksumBits = entropyBits / 32;
  const checksum = hash[0].toString(2).padStart(8, '0').slice(0, checksumBits);
  bits += checksum;
  
  // Split into 11-bit chunks and map to words
  const words = [];
  for (let i = 0; i < bits.length; i += 11) {
    const chunk = bits.slice(i, i + 11);
    const index = parseInt(chunk, 2);
    words.push(BIP39_WORDLIST[index]);
  }
  
  return words.join(' ');
}

// Validate mnemonic checksum
function validateMnemonic(mnemonic: string): boolean {
  const words = mnemonic.trim().split(' ');
  if (![12, 15, 18, 21, 24].includes(words.length)) return false;
  
  // Check all words are in wordlist
  if (!words.every(word => BIP39_WORDLIST.includes(word))) return false;
  
  // Convert words to bits
  let bits = '';
  for (const word of words) {
    const index = BIP39_WORDLIST.indexOf(word);
    bits += index.toString(2).padStart(11, '0');
  }
  
  // Split entropy and checksum
  const checksumBits = words.length / 3;
  const entropyBits = bits.slice(0, -checksumBits);
  const checksum = bits.slice(-checksumBits);
  
  // Verify checksum
  const entropyBytes = [];
  for (let i = 0; i < entropyBits.length; i += 8) {
    entropyBytes.push(parseInt(entropyBits.slice(i, i + 8), 2));
  }
  const entropy = Buffer.from(entropyBytes);
  const hash = require('crypto').createHash('sha256').update(entropy).digest();
  const expectedChecksum = hash[0].toString(2).padStart(8, '0').slice(0, checksumBits);
  
  return checksum === expectedChecksum;
}

// === FREE ENDPOINT - Basic 12-word mnemonic ===
addEntrypoint({
  key: 'generate',
  description: 'Free: Generate a standard 12-word BIP39 mnemonic phrase',
  input: z.object({}),
  price: { amount: 0 },
  handler: async () => {
    const mnemonic = generateMnemonic(12);
    return { 
      output: { 
        mnemonic,
        wordCount: 12,
        format: 'BIP39',
        generatedAt: new Date().toISOString(),
        warning: '⚠️ Never share your mnemonic phrase. Store it securely offline.'
      } 
    };
  },
});

// === PAID ENDPOINT 1 ($0.001) - Custom word count ===
addEntrypoint({
  key: 'generate-custom',
  description: 'Generate mnemonic with custom word count (12, 15, 18, 21, or 24 words)',
  input: z.object({ 
    wordCount: z.number().refine(val => [12, 15, 18, 21, 24].includes(val), {
      message: 'Word count must be 12, 15, 18, 21, or 24'
    })
  }),
  price: { amount: 1000 },
  handler: async (ctx) => {
    const mnemonic = generateMnemonic(ctx.input.wordCount);
    return { 
      output: { 
        mnemonic,
        wordCount: ctx.input.wordCount,
        format: 'BIP39',
        entropyBits: (ctx.input.wordCount * 32) / 3,
        generatedAt: new Date().toISOString()
      } 
    };
  },
});

// === PAID ENDPOINT 2 ($0.002) - Generate multiple ===
addEntrypoint({
  key: 'generate-batch',
  description: 'Generate multiple mnemonics at once (max 10)',
  input: z.object({ 
    count: z.number().min(1).max(10),
    wordCount: z.number().refine(val => [12, 15, 18, 21, 24].includes(val), {
      message: 'Word count must be 12, 15, 18, 21, or 24'
    }).optional().default(12)
  }),
  price: { amount: 2000 },
  handler: async (ctx) => {
    const mnemonics = Array.from({ length: ctx.input.count }, () => 
      generateMnemonic(ctx.input.wordCount)
    );
    return { 
      output: { 
        mnemonics,
        count: mnemonics.length,
        wordCount: ctx.input.wordCount,
        generatedAt: new Date().toISOString()
      } 
    };
  },
});

// === PAID ENDPOINT 3 ($0.002) - Validate mnemonic ===
addEntrypoint({
  key: 'validate',
  description: 'Validate if a mnemonic phrase is valid BIP39 format with correct checksum',
  input: z.object({ 
    mnemonic: z.string()
  }),
  price: { amount: 2000 },
  handler: async (ctx) => {
    const words = ctx.input.mnemonic.trim().split(' ');
    const isValid = validateMnemonic(ctx.input.mnemonic);
    
    return { 
      output: { 
        valid: isValid,
        wordCount: words.length,
        expectedWordCounts: [12, 15, 18, 21, 24],
        allWordsInWordlist: words.every(word => BIP39_WORDLIST.includes(word)),
        validatedAt: new Date().toISOString()
      } 
    };
  },
});

// === PAID ENDPOINT 4 ($0.003) - Generate with prefix ===
addEntrypoint({
  key: 'generate-prefix',
  description: 'Generate mnemonic starting with a specific word (may take longer)',
  input: z.object({ 
    prefix: z.string(),
    wordCount: z.number().refine(val => [12, 15, 18, 21, 24].includes(val)).optional().default(12)
  }),
  price: { amount: 3000 },
  handler: async (ctx) => {
    const prefixWord = ctx.input.prefix.toLowerCase();
    
    if (!BIP39_WORDLIST.includes(prefixWord)) {
      return {
        output: {
          error: 'Prefix word not in BIP39 wordlist',
          suggestion: BIP39_WORDLIST.filter(w => w.startsWith(prefixWord.slice(0, 3))).slice(0, 5)
        }
      };
    }
    
    // Generate until we get one with the desired prefix
    let mnemonic = '';
    let attempts = 0;
    const maxAttempts = 1000;
    
    while (attempts < maxAttempts) {
      mnemonic = generateMnemonic(ctx.input.wordCount);
      if (mnemonic.startsWith(prefixWord + ' ')) break;
      attempts++;
    }
    
    return { 
      output: { 
        mnemonic,
        wordCount: ctx.input.wordCount,
        prefix: prefixWord,
        attempts,
        generatedAt: new Date().toISOString()
      } 
    };
  },
});

// === PAID ENDPOINT 5 ($0.005) - Full analysis ===
addEntrypoint({
  key: 'analyze',
  description: 'Full mnemonic analysis: generate + validate + entropy info + word stats',
  input: z.object({ 
    wordCount: z.number().refine(val => [12, 15, 18, 21, 24].includes(val)).optional().default(12)
  }),
  price: { amount: 5000 },
  handler: async (ctx) => {
    const mnemonic = generateMnemonic(ctx.input.wordCount);
    const words = mnemonic.split(' ');
    const isValid = validateMnemonic(mnemonic);
    
    // Calculate stats
    const uniqueWords = new Set(words);
    const wordLengths = words.map(w => w.length);
    const avgLength = wordLengths.reduce((a, b) => a + b, 0) / wordLengths.length;
    
    return { 
      output: { 
        mnemonic,
        analysis: {
          valid: isValid,
          wordCount: words.length,
          uniqueWords: uniqueWords.size,
          duplicates: words.length - uniqueWords.size,
          avgWordLength: avgLength.toFixed(2),
          shortestWord: Math.min(...wordLengths),
          longestWord: Math.max(...wordLengths),
          entropyBits: (ctx.input.wordCount * 32) / 3,
          possibleCombinations: `2^${(ctx.input.wordCount * 32) / 3}`
        },
        security: {
          strength: ctx.input.wordCount >= 24 ? 'Maximum' : ctx.input.wordCount >= 18 ? 'High' : 'Standard',
          recommendation: ctx.input.wordCount < 18 ? 'Consider 18+ words for long-term storage' : 'Excellent security'
        },
        generatedAt: new Date().toISOString()
      } 
    };
  },
});

const port = Number(process.env.PORT ?? 3000);
console.log(`Mnemonic Generator Agent running on port ${port}`);
console.log(`Loaded ${BIP39_WORDLIST.length} words from BIP39 wordlist`);

export default { port, fetch: app.fetch };
