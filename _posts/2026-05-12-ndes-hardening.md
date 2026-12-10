---
layout: series-post
title: "NDES Hardening: The Details That Break Six Months Later"
description: "Harden SCEP enrollment, authentication, and RA key access, and test that renewals keep working."
date: 2026-05-12
series: ndes
series_part: 2
categories: [pki, adcs, security]
tags: [ADCS, PKI, NDES, SCEP, HSM, Kerberos, gMSA]
author: Ben Coremans
---

I once gave a live demo in front of a room full of security engineers. Starting with nothing but network access to an unhardened NDES server (the Active Directory Certificate Services (ADCS) role for SCEP enrollment), I submitted a SCEP request with a Domain Admin UPN in the Subject Alternative Name. No credentials, no exploit - just a simple SCEP client. The CA issued the certificate without hesitation. Using Invoke-RunAsWithCert I authenticated as Domain Admin via PKINIT directly from the client. No smart card reader needed. The room went quiet.

That attack was possible because of a chain of defaults: no challenge password validation, a weak device template, no SAN validation, and no policy module. Every hardening step in this article breaks part of that chain.

But security is only half the story. The other half is operational reality.

Six months after deployment the service account password expires and nobody notices. Challenge passwords leak in plaintext because the admin page is still HTTP. NTLM relay attacks succeed. The SSL certificate renews, the thumbprint changes, and IIS keeps serving the old binding. Suddenly 802.1X stops working and everyone wonders what changed.

I have seen every single one of these failures in production.

This article covers the hardening steps that actually matter - grouped by what they solve: authentication decisions, network exposure, operational resilience, identity control, and the notorious HSM private key problem.

## 1. Challenge Password Configuration - The First Security Decision

Before touching SSL or Kerberos, decide how NDES will authenticate enrollment requests. This single choice has a massive impact on your security posture.

| Mode | Security Level | When to use | Risk if misused |
|---|---|---|---|
| One-Time Password | Best | MDM or automation can retrieve and distribute passwords | Low |
| Static Password | Acceptable | Devices cannot handle rotating passwords (rotate regularly) | Medium - shared secret |
| No Password | Last resort | Only for legacy devices (e.g. certain old Cisco models) | High - anyone on the network can enroll |

**One-Time Password** is the default and usually the right choice in managed environments.

**Static Password** is acceptable only if you have a disciplined rotation process. Gradenegger provides a scheduled task that forces regeneration by clearing the encrypted password from the registry and restarting the SCEP application pool.

**No Password** should almost never be used. The irony is not lost on me: the only time I have seen it in production was for old Cisco devices that could not handle SCEP challenge passwords over HTTP. The network security vendor's devices are the reason you need to disable authentication on your certificate enrollment service.

If you must run no-password mode, compensate with network controls. Firewall rules restricting NDES access to only the devices that need it. Network ACLs isolating the NDES server. And document the risk formally: get an exception from your ISO, make sure responsibility is clearly assigned, and make sure that someone else signs off on the risk acceptance. Because when something goes wrong with an unauthenticated enrollment endpoint, you want that to be a documented decision, not a surprise.

## 2. Network Exposure & Authentication Hardening

### Force SSL on the Admin Page

By default NDES accepts HTTP connections. The admin page (`/certsrv/mscep_admin`) is where administrators retrieve challenge passwords. Over HTTP those credentials travel in plaintext.

| Endpoint | SSL required? | Why |
|---|---|---|
| `/certsrv/mscep_admin` | **Always** | Challenge passwords and admin credentials |
| `/certsrv/mscep` | Recommended, not required | SCEP payload is CMS-encrypted; SSL adds defense in depth and prevents metadata leakage |

Request a proper web server certificate (ideally using the DNS alias you will configure later), bind it to the Default Web Site on port 443, and enforce SSL on the `mscep_admin` application. I usually enforce it on both endpoints. The overhead is negligible.

### Disable NTLM, Force Kerberos

NTLM is a legacy protocol that should have been retired years ago. It is vulnerable to relay attacks and has no mutual authentication. NDES enables it by default on the admin page.

Switch to Kerberos-only: register the necessary SPNs (especially when using a DNS alias or gMSA), configure IIS to use only `Negotiate:Kerberos`, disable kernel-mode authentication, and set Extended Protection to Required.

One thing I learned the hard way: if you leave kernel-mode authentication enabled while running the application pool as a gMSA, Kerberos silently falls back to NTLM. No error, no warning. IIS tries to decrypt the ticket with the machine key, fails, and negotiates down. You only discover it months later when you review the security logs and see NTLM events you thought you had eliminated.

If you have non-domain devices that cannot do Kerberos, enable Basic Authentication over SSL instead. Basic sends credentials in base64 (not encrypted), so SSL is mandatory. But it is still far better than NTLM because there is no relay attack surface. NTLM should only be re-enabled as an absolute last resort, when nothing else works.

## 3. Operational Resilience

### Use a DNS Alias (A Record, Never CNAME)

Never expose NDES via the server's hostname. Create a stable DNS alias. Use an A record - Kerberos breaks with CNAMEs because the client constructs the SPN based on the underlying hostname instead of the alias. The KDC cannot find a matching SPN, authentication fails, and you get an endless password prompt.

Register the HTTP SPN for the alias on the gMSA. All MDM profiles, documentation and firewall rules should reference the alias only. When you migrate NDES to new hardware later, you only update the DNS record.

### Certificate Auto-Rebind

When the SSL certificate on IIS renews, the binding still points to the old thumbprint. HTTPS breaks on renewal day.

A scheduled task triggered by certificate lifecycle events can automatically update the IIS binding. In a manual setup, you should at least document this risk and have a runbook ready. I have seen this catch teams off guard more than once - everything works for a year, then the web server certificate renews and NDES silently stops serving HTTPS.

## 4. Identity Control - Device Certificate Template

Stop using the ancient "IPSec (Offline request)" V1 template. As discussed in Part 5 of the Enterprise PKI Deployment series, V1 templates cannot be hardened and are vulnerable to ESC15. NDES requires CSP (V2 template) for its RA certificates, but the device certificates issued through NDES can and should use properly hardened V2 or V3 machine templates.

Create a proper V2 machine template with:

- "Supply in the request" enabled (required by NDES)
- "Require authorized signature" with Application Policy set to Certificate Request Agent
- Enrollment permissions restricted to the gMSA

Grant Enroll permissions to the gMSA and publish the template on the CA. Update the NDES registry to use your template. Restart IIS.

If you run TameMyCerts (which you should be, as discussed in [Part 5 of the Enterprise PKI Deployment series]({% post_url 2026-04-28-enterprise-pki-part-5-templates %})), add strict SAN validation rules. The NDES service account enrolls on behalf of every device. Validate each requested identity against your enrollment policy before the CA issues a certificate.

## 5. Private Key Permissions: Where Most HSM Deployments Fail

The gMSA needs read access to the RA certificate private keys. Without it, NDES cannot sign or encrypt requests and fails with cryptic event log entries.

For software keys, you can set permissions through the Certificate Management Console (`certlm.msc`): right-click the certificate, "All Tasks", "Manage Private Keys", and grant the service account Read access. But there is a catch: you cannot configure the IIS application pool identity through the MMC. Gradenegger provides a PowerShell script (`NDESAppPoolKeyPermissions.ps1`) in his NDESmanualInstallation repository that handles this correctly.

For HSM keys, everything changes.

Microsoft's own NDES hardening whitepaper strongly recommends HSM protection: "The use of a Hardware Security Module (HSM) is strongly recommended to generate, store and manage access to NDES keys." But it also immediately notes that "the use of operator/user identification cards or identification to load and use NDES keys in an HSM is not supported" because NDES has no mechanism to interact with an operator prompt. You need module-level protection, not operator card protection. And then there is the permission problem.

When the private key lives inside an HSM, there is no file on disk. There is nothing in `MachineKeys\`. There is nothing for `Get-Acl` to read. The MMC "Manage Private Keys" option and Gradenegger's script both work with software keys because they operate on NTFS file ACLs. With an HSM, there is no file to set an ACL on.

Instead, you need to talk to the HSM vendor's CSP (or KSP) directly to modify the internal security descriptor on the key container. This requires either CryptoAPI P/Invoke calls (for legacy CAPI providers) or CNG equivalents (for newer providers). The exact approach differs per HSM vendor.

I spent weeks figuring this out across Utimaco and Thales HSMs. The permissions procedure depends on whether the provider uses CAPI or CNG.

## 6. Functional Testing & Final Checklist

After all hardening steps, verify everything still works.

Check the Application event log for Event ID 1 from `NetworkDeviceEnrollmentService`. This event confirms NDES started successfully. If you see `NTE_BAD_KEYSET (0x80090016)`, private key permissions are wrong.

From a domain-joined client, browse to the admin page using the alias over HTTPS. You should authenticate automatically via Kerberos and be able to generate a challenge password.

Then test a full SCEP enrollment. Use Gradenegger's NDESTest tool or the built-in `certreq`. If a certificate comes back, NDES is working correctly.

### Before You Call It Done - Production Checklist

- [ ] Challenge password mode chosen and risk-accepted if necessary
- [ ] SSL enforced on `mscep_admin` (and preferably `mscep`)
- [ ] NTLM disabled, Kerberos-only with Extended Protection
- [ ] DNS alias (A record) created with correct SPNs
- [ ] Custom V2 device template with authorized signature requirement
- [ ] TameMyCerts SAN validation active on the device template
- [ ] Private key permissions verified (software or HSM)
- [ ] Full functional test passed (challenge password + SCEP enrollment)
- [ ] Documentation updated (alias, templates, gMSA, risk acceptances)

Do these things and your NDES deployment will be significantly more secure and far more maintainable than the default installation most organizations run.

This is the kind of work that rarely appears on a project plan. Nobody gets praised for enforcing Kerberos or fixing private key permissions on an HSM. But six months from now, when other teams are fighting expired RA certificates, NTLM relay incidents or sudden outages after a certificate renewal, you will know it was worth the effort.

---

**Sources:**
- Uwe Gradenegger (Sleepw4lker). *Enabling SSL for NDES*. [gradenegger.eu](https://www.gradenegger.eu/en/enable-secure-sockets-layer-ssl-for-network-device-enrollment-service-ndes/)
- Uwe Gradenegger (Sleepw4lker). *Disabling NTLM and enforcing Kerberos on NDES*. [gradenegger.eu](https://www.gradenegger.eu/en/disable-ntlm-and-force-kerberos-on-the-administration-web-page-of-the-network-device-registration-service-ndes-upgrade/)
- Uwe Gradenegger (Sleepw4lker). *Configuring NDES with a gMSA*. [gradenegger.eu](https://www.gradenegger.eu/en/configure-the-network-device-enrollment-service-ndes-for-operation-with-a-group-managed-service-account-gmsa/)
- Uwe Gradenegger (Sleepw4lker). *Configuring NDES with an alias*. [gradenegger.eu](https://www.gradenegger.eu/en/configure-the-network-device-enrollment-service-ndes-for-use-with-an-alias/)
- Uwe Gradenegger (Sleepw4lker). *Configure Device Template for NDES*. [gradenegger.eu](https://www.gradenegger.eu/en/configure-device-template-for-network-device-enrollment-service-ndes/)
- Uwe Gradenegger (Sleepw4lker). *Performing a functional test for NDES*. [gradenegger.eu](https://www.gradenegger.eu/en/perform-function-test-for-the-network-device-enrollment-service-ndes/)
- Uwe Gradenegger (Sleepw4lker). *Configuring NDES with a static password*. [gradenegger.eu](https://www.gradenegger.eu/en/configure-the-network-device-enrollment-service-ndes-for-operation-with-a-static-password/)
- Uwe Gradenegger (Sleepw4lker). *Regular password change with static password*. [gradenegger.eu](https://www.gradenegger.eu/en/password-change-when-configuring-the-registration-service-for-network-devices-ndes-with-a-static-password/)
- Uwe Gradenegger (Sleepw4lker): [Blog](https://www.gradenegger.eu/en/) - comprehensive ADCS and PKI reference
- Cooper, M.B. (PKI Solutions) for Microsoft. *Securing and Hardening NDES for Intune and SCCM*. Microsoft Corporation, 2015. [microsoft.com](https://www.microsoft.com/en-us/download/details.aspx?id=46350)
- GitHub: [Sleepw4lker/NDESmanualInstallation](https://github.com/Sleepw4lker/NDESmanualInstallation)
- GitHub: [Sleepw4lker/NDESTest](https://github.com/Sleepw4lker/NDESTest)
