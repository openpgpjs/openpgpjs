import { browserstackLauncher } from '@web/test-runner-browserstack';
import wtrConfig from './web-test-runner.config.ts';
import type { TestRunnerConfig } from '@web/test-runner';

const sharedBrowserstackCapabilities = {
  'browserstack.user': process.env.BROWSERSTACK_USERNAME,
  'browserstack.key': process.env.BROWSERSTACK_ACCESS_KEY,

  project: `openpgpjs/${process.env.GITHUB_EVENT_NAME || 'push'}${process.env.LIGHTWEIGHT ? '/lightweight' : ''}@${process.env.GITHUB_REF_NAME}`,
  name: process.env.GITHUB_WORKFLOW || 'local',
  build: process.env.GITHUB_SHA || `local@${Date.now()}`,
  'browserstack.acceptInsecureCerts': true
};

/**
 * When a requested device is not available (e.g. deprecated), BrowserStack replies to the session request
 * with an error that webdriverio retries and only logs as a warning, so the test run appears to stall
 * without any session showing up on BrowserStack.
 * To surface the issue, the returned launcher checks the requested device against the BrowserStack device list upfront.
 */
async function getBrowserstackLauncherWithCompatibilityCheck(user?: string, key?: string) {
  const response = await fetch('https://api.browserstack.com/automate/browsers.json', {
    headers: {
      Authorization: 'Basic ' + Buffer.from(`${user}:${key}`).toString('base64')
    }
  });
  if (!response.ok) {
    throw new Error(`[Browserstack] Failed to retrieve the list of available devices: HTTP ${response.status}`);
  }
  const availableDevices: { os: string, os_version: string, device: string | null }[] = await response.json();

  return (args: Parameters<typeof browserstackLauncher>[0]) => {
    const { device, os, os_version } = args.capabilities;
    const isAvailable = availableDevices.some(available => (
      available.os === os && available.device === device && (os_version === 'latest' || available.os_version === os_version)
    ));
    if (!isAvailable) {
      throw new Error(`[Browserstack] Requested device is not available (possibly deprecated): ${device} (${os} ${os_version}).
See https://www.browserstack.com/list-of-browsers-and-platforms/automate for the supported ones.`);
    }
    return browserstackLauncher(args);
  };
}

const browserstackLauncherWithCompatibilityCheck = await getBrowserstackLauncherWithCompatibilityCheck(
  sharedBrowserstackCapabilities['browserstack.user'],
  sharedBrowserstackCapabilities['browserstack.key']
);

export default {
  ...wtrConfig,
  protocol: 'https:',
  http2: true,
  sslKey: './127.0.0.1-key.pem',
  sslCert: './127.0.0.1.pem',
  testsStartTimeout: 25000,
  testsStartTimeoutMaxRetries: 3, // custom config from patched test-runner-core
  testsInterruptedMaxRetries: 3, // custom config from patched test-runner-core
  browserStartTimeout: 120000,
  testsFinishTimeout: 600000,
  concurrentBrowsers: 1,
  concurrency: 1, // see https://github.com/modernweb-dev/web/issues/2706
  coverage: false,
  groups: [], // overwrite the field coming from `wrtConfig`
  browsers: [
    browserstackLauncherWithCompatibilityCheck({
      capabilities: {
        ...sharedBrowserstackCapabilities,
        browserName: '[Browserstack] Safari iOS 15',
        device: 'iPhone 13',
        real_mobile: true,
        os: 'ios',
        os_version: '15' // min supported version
      }
    }),
    browserstackLauncherWithCompatibilityCheck({
      capabilities: {
        ...sharedBrowserstackCapabilities,
        browserName: '[Browserstack] Safari iOS latest',
        device: 'iPhone 17 Pro',
        real_mobile: true,
        os: 'ios',
        os_version: 'latest'
      }
    })
  ]
} satisfies TestRunnerConfig;
