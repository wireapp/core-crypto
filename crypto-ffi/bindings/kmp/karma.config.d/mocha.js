// Some tests wait for real time to pass, longer than Mocha's default of 2 seconds.
config.client.mocha = Object.assign(config.client.mocha || {}, { timeout: 30000 });
