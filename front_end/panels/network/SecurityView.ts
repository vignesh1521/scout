// Copyright 2024 The Chromium Authors
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

/* eslint-disable @devtools/no-imperative-dom-api */

import * as i18n from '../../core/i18n/i18n.js';
import * as SDK from '../../core/sdk/sdk.js';
import * as UI from '../../ui/legacy/legacy.js';

import securityViewStyles from './securityView.css.js';

const UIStrings = {
  /**
   * @description Title of the Security analysis section
   */
  securityAnalysis: 'Security Analysis',
  /**
   * @description Label for HTTPS protocol check
   */
  https: 'HTTPS',
  /**
   * @description Label for HTTP Strict Transport Security header check
   */
  hsts: 'Strict-Transport-Security',
  /**
   * @description Label for Content Security Policy header check
   */
  csp: 'Content-Security-Policy',
  /**
   * @description Label for X-Frame-Options header check
   */
  xFrameOptions: 'X-Frame-Options',
  /**
   * @description Label for X-Content-Type-Options header check
   */
  xContentTypeOptions: 'X-Content-Type-Options',
  /**
   * @description Label for Referrer-Policy header check
   */
  referrerPolicy: 'Referrer-Policy',
  /**
   * @description Label for CORS wildcard check
   */
  corsWildcard: 'CORS Wildcard',
  /**
   * @description Label for security score
   */
  securityScore: 'Security Score',
  /**
   * @description Text shown when the security check passed
   */
  present: 'Present',
  /**
   * @description Text shown when the security check failed
   */
  missing: 'Missing',
  /**
   * @description Text shown when CORS wildcard is detected (warning)
   */
  detected: 'Detected',
  /**
   * @description Text shown when CORS wildcard is not present (ok)
   */
  ok: 'OK',
} as const;
const str_ = i18n.i18n.registerUIStrings('panels/network/SecurityView.ts', UIStrings);
const i18nString = i18n.i18n.getLocalizedString.bind(undefined, str_);

interface SecurityCheck {
  label: string;
  status: boolean;
  isWarning?: boolean;
}

export class SecurityView extends UI.Widget.VBox {
  #request: SDK.NetworkRequest.NetworkRequest;

  constructor(request: SDK.NetworkRequest.NetworkRequest) {
    super();
    this.#request = request;
    this.contentElement.classList.add('security-view');
  }

  override wasShown(): void {
    super.wasShown();
    this.registerRequiredCSS(securityViewStyles);
    this.render();
  }

  private render(): void {
    this.contentElement.removeChildren();

    const checks = this.performSecurityChecks();
    const score = this.calculateSecurityScore(checks);

    const container = this.contentElement.createChild('div', 'security-container');

    // Title
    const title = container.createChild('div', 'security-title');
    title.textContent = i18nString(UIStrings.securityAnalysis);

    // Security checks
    const checksContainer = container.createChild('div', 'security-checks');
    for (const check of checks) {
      this.renderSecurityCheck(checksContainer, check);
    }

    // Security score
    const scoreContainer = container.createChild('div', 'security-score');
    const scoreLabel = scoreContainer.createChild('span', 'security-score-label');
    scoreLabel.textContent = i18nString(UIStrings.securityScore) + ':';
    const scoreValue = scoreContainer.createChild('span', 'security-score-value');
    scoreValue.textContent = ` ${score} / 100`;
    scoreValue.classList.add(this.getScoreClass(score));
  }

  private renderSecurityCheck(container: Element, check: SecurityCheck): void {
    const row = container.createChild('div', 'security-check-row');

    const label = row.createChild('span', 'security-check-label');
    label.textContent = check.label + ':';

    const status = row.createChild('span', 'security-check-status');
    if (check.isWarning) {
      status.textContent = check.status ? i18nString(UIStrings.detected) : i18nString(UIStrings.ok);
      status.classList.add(check.status ? 'status-warning' : 'status-pass');
    } else {
      status.textContent = check.status ? i18nString(UIStrings.present) : i18nString(UIStrings.missing);
      status.classList.add(check.status ? 'status-pass' : 'status-fail');
    }
  }

  private performSecurityChecks(): SecurityCheck[] {
    const url = this.#request.url();
    const protocol = this.#request.protocol;
    const responseHeaders = this.#request.responseHeaders;

    const checks: SecurityCheck[] = [];

    // Check HTTPS
    const isHttps = url.startsWith('https://') || protocol.toLowerCase().includes('h2') || protocol.toLowerCase().includes('h3');
    checks.push({
      label: i18nString(UIStrings.https),
      status: isHttps,
    });

    // Check for security headers
    checks.push({
      label: i18nString(UIStrings.hsts),
      status: this.hasHeader(responseHeaders, 'strict-transport-security'),
    });

    checks.push({
      label: i18nString(UIStrings.csp),
      status: this.hasHeader(responseHeaders, 'content-security-policy'),
    });

    checks.push({
      label: i18nString(UIStrings.xFrameOptions),
      status: this.hasHeader(responseHeaders, 'x-frame-options'),
    });

    checks.push({
      label: i18nString(UIStrings.xContentTypeOptions),
      status: this.hasHeader(responseHeaders, 'x-content-type-options'),
    });

    checks.push({
      label: i18nString(UIStrings.referrerPolicy),
      status: this.hasHeader(responseHeaders, 'referrer-policy'),
    });

    // Check for CORS wildcard (warning check - inverse logic)
    const corsWildcard = this.checkCorsWildcard(responseHeaders);
    checks.push({
      label: i18nString(UIStrings.corsWildcard),
      status: corsWildcard,
      isWarning: true,
    });

    return checks;
  }

  private hasHeader(headers: SDK.NetworkRequest.NameValue[], headerName: string): boolean {
    return headers.some(header => header.name.toLowerCase() === headerName.toLowerCase());
  }

  private checkCorsWildcard(headers: SDK.NetworkRequest.NameValue[]): boolean {
    const corsHeader = headers.find(header => header.name.toLowerCase() === 'access-control-allow-origin');
    return corsHeader?.value === '*';
  }

  private calculateSecurityScore(checks: SecurityCheck[]): number {
    let score = 0;
    const regularChecks = checks.filter(check => !check.isWarning);
    const warningChecks = checks.filter(check => check.isWarning);

    // Regular checks: 15 points each (6 checks = 90 points)
    for (const check of regularChecks) {
      if (check.status) {
        score += 15;
      }
    }

    // Warning checks: 10 points if no issues (1 check = 10 points)
    for (const check of warningChecks) {
      if (!check.status) {
        score += 10;
      }
    }

    return Math.min(score, 100);
  }

  private getScoreClass(score: number): string {
    if (score >= 80) {
      return 'score-good';
    }
    if (score >= 50) {
      return 'score-medium';
    }
    return 'score-poor';
  }
}
