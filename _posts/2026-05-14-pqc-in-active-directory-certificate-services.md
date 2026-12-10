---
layout: post
title: "PQC in Active Directory Certificate Services: The Engine Is In, but the Road Isn't Built Yet"
description: "What the Windows Server Summit revealed about ML-DSA support in AD CS and what to test in the first phase."
date: 2026-05-14
categories: [pki, adcs, security]
tags: [ADCS, PKI, PQC, ML-DSA, cryptography]
author: Ben Coremans
---

I watched the Windows Server Summit session on ADCS and post-quantum cryptography this week. My first reaction: it is real. Microsoft actually shipped ML-DSA support in Active Directory Certificate Services.

My second reaction: you cannot use it for anything practical yet.

Both of those reactions are correct, and that is exactly what makes this interesting.

## What Happened

On May 12, 2026, Microsoft released the May cumulative update for Windows Server 2025 (KB5087539). The release notes mention security fixes. They do not mention that post-quantum cryptography just landed in ADCS. Quietly, without fanfare, ML-DSA support appeared.

One day later, at the Windows Server Summit, the ADCS team - Tanya (product manager) and Todd Radi (principal software engineer) - laid out the full picture. A phased roadmap, a live demo on a domain called pqlab.local, and concrete guidance.

I have been working with ADCS for over a decade. PQC has been "coming" for years. Vendors have used the quantum threat to sell managed PKI replacements, claiming Microsoft could not keep up. Well - it shipped. And the people who said ADCS was dead were wrong.

But the people who expected a production-ready solution were also wrong. This is Phase 1. And Phase 1 is a foundation, not a finished product.

## Why Now

The ADCS team opened with three drivers. I have heard versions of this argument for years, but the framing was direct.

Harvest now, decrypt later. Nation-state actors are capturing encrypted traffic today. When quantum hardware catches up, they will decrypt it. If your PKI is signing documents or authenticating users, that traffic is being archived somewhere. The organizations I work with are already getting questions about this from their security teams and from regulators.

Certificate volumes are exploding. Short-lived certificates, machine identities, cloud workloads, IoT. What used to be hundreds of certificates per CA per year is now millions. The infrastructure was not designed for this scale, and adding post-quantum key sizes on top makes the scaling question more urgent.

PKI changes are slow. Every protocol, every system, every dependency has assumptions about key sizes, signature formats, and hash algorithms baked in. You cannot flip a switch. Every year you delay is a year of accumulated risk.

None of this is controversial. What matters is that Microsoft now has a concrete answer instead of a roadmap slide.

## What Phase 1 Actually Does

ML-DSA is the Module-Lattice-Based Digital Signature Algorithm, standardized by NIST as FIPS 204 in August 2024. Three parameter sets are supported:

- ML-DSA-44: ~128-bit security, 1,312-byte public key, 2,420-byte signature
- ML-DSA-65: ~192-bit security, 1,952-byte public key, 3,309-byte signature
- ML-DSA-87: ~256-bit security, 2,592-byte public key, 4,627-byte signature

Compare that to RSA-2048 (294-byte public key) or ECDSA P-256 (72-byte signature). These are not rounding errors. If you have infrastructure that validates signatures over constrained links, this will matter. At scale, expect noticeably larger CRLs and OCSP responses once you start issuing ML-DSA certificates.

What you can do today:

- Build a new CA with an ML-DSA key pair (root, subordinate, enterprise, standalone)
- Issue ML-DSA certificates for code signing and document signing
- Configure OCSP responders with ML-DSA signing certificates
- Sign code with signtool and validate on Windows 11 24H2+ with the May update

What you cannot do:

- TLS - you cannot bind an ML-DSA certificate to IIS for HTTPS
- Kerberos - no smart card logon, no PKINIT
- S/MIME - no email encryption
- Anything outside Windows - Linux, macOS, older Windows clients will reject ML-DSA signatures

That last point is the one that matters most. Code signing technically works. But who validates it? Right now, only Windows 11 24H2 with the May 2026 update. Your Linux build servers, your macOS developer machines, your Windows 10 endpoints - they will reject it.

Phase 1 is a lab exercise, not a production migration.

## The NoHash Change

There is a fundamental shift in how signing works that you will encounter immediately.

With RSA or ECDSA, you choose a hash algorithm separately: SHA-256, SHA-384, SHA-512. With ML-DSA, there is no separate hash. The algorithm uses pure signing mode - it handles hashing internally (SHAKE-256 for ML-DSA-44/65, SHAKE-512 for ML-DSA-87), so ADCS shows "NoHash" instead of letting you pick SHA-256/384/512.

You will see NoHash in the CA wizard, in certificate properties, and in PowerShell output. When installing a CA via PowerShell, the installation requires explicit parameters. The key line is the CryptoProviderName syntax - the algorithm name is prefixed to the KSP with a # separator:

Install-AdcsCertificationAuthority -CACommonName "Contoso PQC Root CA" -CryptoProviderName "ML-DSA:65#Microsoft Software Key Storage Provider" -HashAlgorithmName "NoHash" -ValidityPeriodUnits 15 -CAType StandaloneRootCA

You must explicitly set -HashAlgorithmName "NoHash" because CertOCM default properties are initialized to RSA/SHA256. When you change the public key algorithm, the hash algorithm does not flip automatically.

Small detail. Easy to miss. Guaranteed to cause failed installations.

## The Template Gotchas

During the Summit demo, the team duplicated an existing code signing template. When they opened the cryptography tab, ML-DSA was not listed.

Two reasons, both predictable if you know ADCS well enough:

CSP vs KSP. The default template compatibility uses legacy CSP mode. ML-DSA requires KSP mode - set the compatibility to Windows Server 2008 or later. CSP templates cannot use CNG algorithms. ML-DSA is a CNG algorithm. No error message, no hint. Just a missing dropdown entry.

Purpose must be Signature. ML-DSA is a signature-only algorithm - it does not do key encipherment. If the template's Request Handling purpose is set to Encryption or Signature and Encryption, ML-DSA disappears from the algorithm list with zero error message. It must be set to Signature only. Vadims Podans caught this in his testing on sysadmins.lv. It is not in the official documentation yet.

Both of these will trip up early adopters. They are not bugs - they follow logically from how ADCS template architecture works. But they are not intuitive, and the error feedback is nonexistent.

## You Cannot Upgrade an Existing CA

This one is non-negotiable. You cannot convert an RSA or ECDSA CA to PQC. You cannot change the signing algorithm on a running CA. You deploy a new CA with an ML-DSA key pair and run both in parallel.

If you have an ADCS hierarchy with 10 years of templates, policies, GPO links, and automation wrapped around it, you are now looking at a second parallel hierarchy. That is a significant architectural decision. You are not patching your existing PKI - you are extending it.

This is the bridge. And the bridge is going to be years long, not months.

## Phase 2 Is When It Gets Real

Targeted for H2 2026. Two components that change everything:

Composite certificates. A single certificate containing both a classical signature (e.g., ECDSA P-256) and a post-quantum signature (ML-DSA-65). During validation, both must verify. Systems that cannot yet handle ML-DSA still see a valid ECDSA signature. Systems that can handle ML-DSA validate both.

This is the actual migration path. No flag day. No forced cutover. Gradual, backward-compatible adoption.

ML-KEM. The key encapsulation mechanism (NIST FIPS 203). ML-DSA handles signatures. ML-KEM handles confidentiality - the key establishment phase of TLS. Without ML-KEM, your TLS sessions remain vulnerable to harvest-now-decrypt-later even if your certificates are ML-DSA-signed.

Phase 2 is when production use becomes viable for most organizations. Phase 1 is the foundation. Phase 2 is the house.

## Your HSM May Not Be Ready

Before you start testing, check your firmware.

- Thales Luna - ML-DSA from firmware 7.9.0
- Entrust nShield - ML-DSA with FIPS 140-3 Level 3 validation from firmware 13.8.0 (August 2025)
- Utimaco SecurityServer - ML-DSA via Quantum Protect solution

If your HSM firmware is behind, ML-DSA will not appear in the KSP. You will get enrollment failures with no useful error message. The CA may report the algorithm as supported while the HSM silently refuses to generate the key.

Software KSP works fine for lab and testing. But production CAs will almost certainly need HSM-backed keys, which means firmware updates first. HSM firmware upgrades in production are projects. Downtime, validation, rollback testing. This is not a quick patch. Plan for it.

## What I Am Going to Do

I am going to set up a test environment, build a CA with ML-DSA, generate some certificates, and see where it breaks. Not because I have a production use case today - I do not. But because when Phase 2 arrives, I want to understand the behavior, the edge cases, and the operational impact before I have to make real decisions.

That is my advice if you manage ADCS infrastructure: lab and learn. Not production.

Talk to your HSM vendor about firmware support. Talk to your application teams about CNG readiness. Inventory your TLS versions - TLS 1.3 is a prerequisite for post-quantum key exchange, and if you still have TLS 1.2-only endpoints, those will be stuck.

But do not rush. HNDL is not a deadline. It is a direction. You have time. Use it to prepare, not to panic.

## What Microsoft Got Right

They did not force adoption. They did not ship Phase 1 and claim it is production-ready. They shipped a foundation and said: "Here is Phase 1. Lab it. Learn it. Phase 2 is coming."

That is how you migrate an ecosystem without breaking it.

The release notes for KB5087539 do not even mention ML-DSA. That silence is deliberate. This is infrastructure for the future, not a marketing announcement. The people who need to know will find it. The rest will catch up when Phase 2 makes it practical.

## Summary

Phase 1 status at a glance:

- ML-DSA CA deployment: Available now
- Code signing: Works (Windows 11 24H2+ only)
- OCSP with ML-DSA: Works
- TLS / IIS binding: Not in Phase 1
- Kerberos / smart card: Not in Phase 1
- Composite certificates: Phase 2 (H2 2026)
- ML-KEM key exchange: Phase 2 (H2 2026)
- In-place CA upgrade: Not possible - new CA required
- HSM support: Check firmware version

The engine is in. The road is not built yet. But the direction is clear, and the foundation is solid.

Start your labs. Phase 2 is months away, not years.

---

## Sources

- [Microsoft Windows Server Summit 2026 - "Future-proofing PKI with AD CS in Windows Server 2025"](https://www.youtube.com/watch?v=TlCcMbhqwE4) - Tanya and Todd Radi, Microsoft ADCS team, May 13, 2026
- [Meet PQC (ML-DSA) support in Active Directory Certificate Services!](https://www.sysadmins.lv/blog-en/meet-pqc-ml-dsa-support-in-active-directory-certificate-services.aspx) - Vadims Podans, sysadmins.lv, May 14, 2026
- [FIPS 204: Module-Lattice-Based Digital Signature Standard](https://doi.org/10.6028/NIST.FIPS.204) - NIST, August 2024
- [KB5087539 - Windows Server 2025, May 2026 Cumulative Update](https://support.microsoft.com/en-us/topic/may-12-2026-kb5087539-os-build-26100-32860-fe3fd635-23fc-41bd-b7a7-00e57c1c4f91) - Microsoft
