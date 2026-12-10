---
layout: series-post
title: "Don't Use the Default NDES Installer"
description: "Why the default installer creates operational and security problems, and how to deploy NDES with renewable RA certificates."
date: 2026-05-05
series: ndes
series_part: 1
categories: [pki, adcs, security]
tags: [ADCS, PKI, NDES, SCEP, templates]
author: Ben Coremans
---

*This is the first article in the NDES in Enterprise Environments series, a companion to my Enterprise PKI Deployment (2026 Edition) series. [Cryptography]({% post_url 2026-04-14-enterprise-pki-part-3-cryptography %}) and [Templates]({% post_url 2026-04-28-enterprise-pki-part-5-templates %}) provide the most relevant background for what follows here.*

Two years after deploying NDES - the Network Device Enrollment Service, part of Active Directory Certificate Services (ADCS) - the phone rings: 802.1X is down. No switches can authenticate. MDM enrollments are failing. Nothing changed on the network side.

The RA certificates had expired.

Not the device certificates. Not the web server certificate. The two Registration Authority certificates that NDES uses to sign and encrypt every single SCEP request. They were issued during the initial installation using Microsoft's default V1 templates: CEPEncryption and Exchange Enrollment Agent (Offline Request). Both are ancient user templates from the Windows 2000 era.

The installer handles the initial request and import for you. It works - once.

Two years later the certificates expire. V1 templates do not support auto-renewal, and because they were issued to a user account, the machine account cannot request new ones. Renewal becomes a painful manual process: find someone with enrollment rights, log in as that user, request new certificates in the user store, export them with private keys, import them into the machine store, update the thumbprints in the registry, fix the private key permissions, and restart IIS.

If you are lucky, the original installing user still exists and still has rights. If you are not lucky - and in most enterprises that person left the company eighteen months ago - you have a real problem.

This is not an edge case. This is what happens with every default NDES deployment, like clockwork, every two years.

I have deployed NDES in small single-forest environments and in large multi-forest infrastructures with HSM-protected CAs. Every single time, the default installer created problems that only surfaced later in production.

Here is why it is broken, and what I do instead.

## The Three Fundamental Problems

The NDES role itself is fine. The installer is what is broken. It makes three decisions that range from unsafe to outdated to outright wrong.

### 1. Enterprise Admin Rights for a Web Service

The standard installer requires you to be logged in as an Enterprise Admin on the NDES server - just to install a web service.

NDES is not a Tier-0 component. It is a certificate enrollment endpoint for switches, access points, and mobile devices. It does not need domain-wide privileges. Yet the installer forces you to hand over Enterprise Admin rights to configure IIS and request two certificates.

Even Microsoft's own NDES hardening whitepaper (written by Mark B. Cooper of PKI Solutions) acknowledges that the installer "must be a member of the Enterprise Admins group." The whitepaper recommends role separation with four distinct accounts, but does not solve the fundamental problem: the installer itself offers no support for that separation. You can delegate permissions afterward, but you cannot avoid the initial high-privilege exposure.

If that server is compromised during or after installation, you have just handed an attacker Enterprise Admin credentials on a system that faces the network. In any environment that follows the Administrative Tiering Model, this is completely unacceptable.

### 2. Ancient V1 RA Templates

The two Registration Authority certificates are issued using unmodified V1 templates from the Windows 2000 era. You cannot change key lengths, enable HSM support, or add subject restrictions. And because the Enrollment Agent template is a user template, the computer account cannot auto-renew it.

As discussed in Part 5 of the Enterprise PKI Deployment series, V1 templates cannot be hardened and are vulnerable to ESC15. The NDES installer publishes exactly these templates on your CA - even after you have cleaned up the defaults. In production you want V2 machine templates: custom key lengths, HSM support if required, proper enrollment restrictions, and automatic renewal via Group Policy. The default installer gives you none of these.

### 3. Forced CA Service Restart

The installer restarts the Certificate Authority service during configuration. In normal environments this is merely annoying. In environments with strict auditing or HSM-protected CAs, it can be disastrous.

As Gradenegger documents:

> "The original NDES installation routine restarts the certification authority service, which does not always work reliably, depending on the Audit settings and Hardware Security Module used."

I have seen half-configured NDES installations that appeared to succeed but never actually worked because the CA restart failed silently.

## The Right Way: Bypass the Installer Completely

The correct approach was documented by Uwe Gradenegger: install NDES without Enterprise Administrator permissions. A fair disclaimer: as Gradenegger notes, this method "works in practice, but has not been tested by the manufacturer (Microsoft) and is therefore not officially supported." I have used it in production across multiple environments without issues. The trade-off between an unsupported but secure installation and an officially supported but insecure one is not a difficult decision.

The process consists of eight deliberate steps:

1. **Configure the CA for SubjectTemplate support.** Add UnstructuredName, UnstructuredAddress, and DeviceSerialNumber to the CA's SubjectTemplate registry key so NDES can embed device information in certificate requests.

2. **Create custom V2 RA templates.** Base them on CEPEncryption and Enrollment Agent (Computer), not the user variant. Set proper key lengths, configure HSM CSP if needed, and restrict enrollment to the NDES computer account. As covered in Part 5 of the Enterprise PKI Deployment series, V2 templates support CSP selection and enrollment restrictions that V1 cannot provide.

3. **Install the binaries only.** Install the `ADCS-Device-Enrollment` Windows feature. Do NOT run `Install-AdcsNetworkDeviceEnrollmentService`. That cmdlet is the trap that triggers all the default problems.

4. **Request the RA certificates.** Request them using your custom V2 templates. They will be issued to the computer account, stored in the machine certificate store, and auto-renew via Group Policy.

5. **Configure the NDES registry settings.** Populate `HKLM:\SOFTWARE\Microsoft\Cryptography\MSCEP` with certificate thumbprints, CA configuration string, challenge password settings, and template configuration.

6. **Configure a gMSA service account.** Run NDES under a Group Managed Service Account. Passwords rotate automatically every 30 days. No expiration tickets, no midnight service failures.

7. **Set private key permissions.** Grant the gMSA read access to the RA private keys. For software keys this is straightforward. For HSM keys the approach is entirely different (covered in Part 2).

8. **Restart IIS and verify.** Browse to the SCEP endpoint and confirm the service responds.

It takes longer than the wizard, but the result is fundamentally better.

## What This Changes

With the manual bypass approach you get:

- **No Enterprise Admin exposure** during installation. A PKI admin with delegated permissions handles everything.
- **Machine-based RA certificates that auto-renew** via Group Policy. No more two-year expiration surprises.
- **HSM support** for RA private keys if your CA infrastructure uses hardware key storage.
- **Controlled CA interaction.** You decide when (or if) the CA service restarts.
- **Tiering Model compliance.** NDES can safely remain Tier-1 instead of becoming an accidental Tier-0 asset.

## What Comes Next

This article explained why the default NDES installer is broken and what the correct foundation looks like.

Part 2 covers the post-installation hardening steps that most deployments skip: challenge password configuration, SSL enforcement, Kerberos-only authentication, DNS aliases, private key permissions (especially with HSM), device template hardening, and the real-world consequences of skipping them.

This series builds directly on the template hardening principles from [Part 5 of the Enterprise PKI Deployment series]({% post_url 2026-04-28-enterprise-pki-part-5-templates %}). The V1 template problem described here is exactly why that article recommends unpublishing all V1 templates from production CAs and why TameMyCerts enforcement is essential.

---

**Sources:**
- Uwe Gradenegger (Sleepw4lker). *Installing the Network Device Enrollment Service (NDES) without Enterprise Administrator permissions*. [gradenegger.eu](https://www.gradenegger.eu/en/install-network-device-enrollment-service-ndes-without-enterprise-administrator-permissions/)
- Uwe Gradenegger (Sleepw4lker). *NDES role configuration fails with RPC_S_SERVER_UNAVAILABLE*. [gradenegger.eu](https://www.gradenegger.eu/en/ndes-role-configuration-fails-with-rpc_s_server_unavailable/)
- Uwe Gradenegger (Sleepw4lker). *Using custom RA certificate templates for NDES*. [gradenegger.eu](https://www.gradenegger.eu/en/use-your-own-registration-authority-ra-certificate-templates-for-network-device-enrollment-service-ndes/)
- Cooper, M.B. (PKI Solutions) for Microsoft. *Securing and Hardening NDES for Intune and SCCM*. Microsoft Corporation, 2015. [microsoft.com](https://www.microsoft.com/en-us/download/details.aspx?id=46350)
- GitHub: [Sleepw4lker/NDESmanualInstallation](https://github.com/Sleepw4lker/NDESmanualInstallation)
