// Compatibility entry point for the 3.3 sequential profile.
process.argv[2]='33';process.argv[3]??='2500';
await import('../benchmark/profile.mjs');
