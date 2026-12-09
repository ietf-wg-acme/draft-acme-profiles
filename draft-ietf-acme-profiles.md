---
title: "Automated Certificate Management Environment (ACME) Profiles Extension"
abbrev: "ACME Profiles"
category: std

docname: draft-ietf-acme-profiles-latest
submissiontype: IETF
consensus: true
v: 3
area: "Security"
workgroup: "Automated Certificate Management Environment"
venue:
  group: "Automated Certificate Management Environment"
  type: "Working Group"
  mail: "acme@ietf.org"
  arch: "https://mailarchive.ietf.org/arch/browse/acme/"
  github: "aarongable/draft-acme-profiles"
  latest: "https://aarongable.github.io/draft-acme-profiles/draft-ietf-acme-profiles.html"

author:
 -
    fullname: "Aaron Gable"
    organization: Internet Security Research Group
    email: "aaron@letsencrypt.org"

normative:
  RFC8555:
  RFC2397:

informative:

--- abstract

This document defines how an Automated Certificate Management Environment (ACME) server may offer a selection of different certificate profiles to ACME clients and how those clients may indicate which profile they want.

--- note_Current_Implementations

This note is to be removed before publishing as an RFC.

This document is implemented by at least two ACME Servers ([Boulder](https://github.com/letsencrypt/boulder/issues/7309) and [Pebble](https://github.com/letsencrypt/pebble/pull/473)), and at least seven ACME Clients ([Certbot](https://github.com/certbot/certbot/issues/10194), [Lego](https://github.com/go-acme/lego/pull/2415), [eggsampler/acme](https://github.com/eggsampler/acme/pull/25), [caddy](https://github.com/caddyserver/caddy/commit/2c4295ee48f494bc8dda5fa09b37612d520c8b3b), [certifytheweb](https://docs.certifytheweb.com/blog/acme-profiles-draft/), [poshacme](https://github.com/rmbolger/Posh-ACME/releases/tag/v4.28.0), and [dehydrated](https://github.com/dehydrated-io/dehydrated/pull/956)). It is deployed by the [Let's Encrypt CA](https://letsencrypt.org/docs/profiles/), and is being actively used to manage migrations [away from the tlsClientAuth EKU](https://letsencrypt.org/2025/05/14/ending-tls-client-authentication) and [towards shorter-lived certificates](https://letsencrypt.org/2025/12/02/from-90-to-45).

--- middle

# Introduction

Throughout the history of the WebPKI, Certification Authorities (CAs) have used "profiles" to describe the kinds of certificates they issue. For example, an "S/MIME" profile might indicate that the resulting certificate will contain the `id-kp-emailProtection` Extended Key Usage (EKU) {{?RFC5280}} and use a Certificate Policy OID to assert compliance with the CA/Browser Forum S/MIME Baseline Requirements; or a "Constrained Sub-CA" profile might indicate the inclusion of the Basic Constraints extension, the keyCertSign Key Usage, and a Name Constraints extension. Subscribers generally select a profile as part of their certificate ordering process or negotiations with the CA, depending on their needs (and sometimes their budget).

The Automated Certificate Management Environment (ACME) protocol {{RFC8555}} only allows clients to customize their certificate in two ways: the newOrder request allows selection of the identifiers (generally Subject Alternative Names) and validity period; and the finalize request contains a Certificate Signing Request (CSR) in which the client can theoretically include any combination of fields and extensions that they desire. But requesting certificate features via the CSR is onerous, error-prone, and dangerous. Numerous compliance incidents across the WebPKI have been caused by CAs trusting values included in a CSR and copying them directly into the issued certificate. It requires ACME clients to know how to construct a valid CSR, provides no mechanism for servers to advertise what CSR fields they are willing to accept, and means that CAs have to evaluate on a case-by-case basis which combinations of requested features they are willing to issue.

This document provides a mechanism for ACME servers to advertise what certificate profiles they offer, and for ACME clients to select a profile when creating a new Order. This allows site operators to make informed decisions about the kind of certificate they request, without placing an undue burden on ACME Clients or Servers to transmit such information in the form of a CSR. This mechanism also encourages the evolution of the WebPKI by allowing CAs to more easily offer new and improved profiles while maintaining backwards compatibility for old subscribers.

# Conventions and Definitions

{::boilerplate bcp14-tagged}

This document uses the terms defined in {{Section 3 of !RFC8555}}.

# Extensions to the Directory Resource

An ACME server indicates that it implements this specification by including a `profiles` field within the `meta` field of its Directory object.

`profiles` (optional, object):  A map of profile names to URLs.

Each profile name is a short unique identifier of the profile, and each URL points to a human-readable description of that profile. CAs MAY use data URIs {{RFC2397}} to provide an in-line text description if they do not wish to host external documentation pages. ACME clients SHOULD present these profile names and URLs to their operator during initial setup and at appropriate times thereafter.

~~~ text
HTTP/1.1 200 OK
Content-Type: application/json

{
  "newNonce": "https://acme.example.com/new-nonce",
  "newAccount": "https://acme.example.com/new-account",
  "newOrder": "https://acme.example.com/new-order",
  "newAuthz": "https://acme.example.com/new-authz",
  "revokeCert": "https://acme.example.com/revoke-cert",
  "keyChange": "https://acme.example.com/key-change",
  "meta": {
    "termsOfService": "https://example.com/acme/terms",
    "website": "https://example.com/docs",
    "caaIdentities": ["example.com"],
    "externalAccountRequired": false,
    "profiles": {
      "profile1": "https://example.com/docs/profiles#profile1",
      "profile2": "data:text/plain;charset=utf-8,profile%202"
    }
  }
}
~~~

# Extensions to the Order Resource

In order to convey information about the profile associated with an Order, a new field is added to the Order object:

`profile` (string, optional): A string that uniquely identifies the profile which will be used to affect issuance of the certificate requested by this Order.

To select a profile, the client includes the desired profile name in the `profile` field of the Order object they supply to the newOrder request. An example is depicted hereafter:

~~~ text
POST /acme/new-order HTTP/1.1
Host: acme.example.com
Content-Type: application/jose+json

{
  "protected": base64url({
    "alg": "ES256",
    "kid": "https://acme.example.com/acct/evOfKhNU60wg",
    "nonce": "5XJ1L3lEkMG7tR6pA00clA",
    "url": "https://acme.example.com/new-order"
  }),
  "payload": base64url({
    "identifiers": [{"type": "dns", "value": "example.org"}],
    "profile": "profile1"
  }),
  "signature": "H6ZXtGjTZyUnPeKn...wEA4TklBdh3e454g"
}
~~~

A client SHOULD NOT request a profile name that is not advertised in the server's Directory metadata object. The server SHOULD reject all newOrder requests which specify a profile that the server is not advertising, but MAY accept them in extenuating circumstances. For example, when a private profile name has been agreed upon with the client via out-of-band mechanisms, or when replacing a certificate during a mass revocation event that was originally issued under a now-deprecated profile.

The server MUST reject any newOrder request that specifies a profile that is incompatible with the rest of the contents of the request (e.g., a "tls-server-auth" profile alongside an identifier of type "email" or a "super-special" profile requested by an account which is not on the appropriate allowlist).

If the server rejects a newOrder request due to the requested profile, the server MUST respond with a problem document of type "invalidProfile" (see Section 6.3).

If the server accepts the request, the server responds with an Order object including the selected profile. An example of successful response is shown below:

~~~ text
HTTP/1.1 201 Created
Replay-Nonce: MYAuvOpaoIiywTezizk5vw
Link: <https://acme.example.com/directory>;rel="index"
Location: https://acme.example.com/order/TOlocE8rfgo

{
  "status": "valid",
  "expires": "2025-01-01T12:00:00Z",
  "identifiers": [{"type": "dns", "value": "example.org"}],
  "profile": "profile1",
  "authorizations": ["https://acme.example.com/authz/PAniVnsZcis"],
  "finalize": "https://acme.example.com/order/TOlocE8rfgo/finalize"
}
~~~

If a server is advertizing profiles but receives a newOrder request which does not identify a specific profile, it is RECOMMENDED that the server select a profile and associate it with the new Order object.

If a server receives a request to finalize an Order whose profile the CA is no longer willing to issue under, it MUST respond with a problem document of type "invalidProfile". The server SHOULD attempt to avoid this situation, e.g., by ensuring that all Orders for a profile have expired before it stops issuing under that profile.

# Security Considerations

The extensions to the ACME protocol described in this document build upon the Security Considerations and threat model defined in {{Section 10.1 of RFC8555}}. It does not change the account management or identifier validation flows, so the security considerations are largely unchanged.

The one exception is in regards to CA Policy Considerations. {{RFC8555}} does not address how a server should determine whether it is willing to issue the certificate as requested by the finalize CSR. This document greatly simplifies this determination by making the contents of the CSR (beyond the Subject Alternative Names and Subject Public Key) irrelevant to the decision-making process.

Additionally, by moving profile selection out of the finalize CSR and into the Order resource itself, this document reduces the need for ACME clients and servers to parse and process the contents of CSRs. This increases the security and stability of the WebPKI as a whole by reducing the incidence of parsing errors and the likelihood of values being copied directly from the CSR into the resulting certificate.

# IANA Considerations

## ACME Directory Metadata Fields

IANA is requested o add the following entry to the "ACME Directory Metadata Fields" registry within the "Automated Certificate Management Environment (ACME) Protocol" registry group at <https://www.iana.org/assignments/acme>:

Field Name  | Field Type | Reference
------------|------------|-----------
profiles    | object     | This document

## ACME Order Object Fields

IANA is requested to add the following entry to the "ACME Order Object Fields" registry within the "Automated Certificate Management Environment (ACME) Protocol" registry group at <https://www.iana.org/assignments/acme>:

Field Name | Field Type | Configurable | Reference
-----------|------------|--------------|-----------
profile    | string     | true         | This document

## ACME Error Types

IANA is requested to add the following entry to the "ACME Error Types" registry within the "Automated Certificate Management Environment (ACME) Protocol" registry group at <https://www.iana.org/assignments/acme>:

Type           | Description | Reference
---------------|-------------|-----------
invalidProfile | The request specified a profile which this server does not support | This document

--- back

# Acknowledgments
{:numbered="false"}

My thanks to Phil Porada for spearheading the implementation of this protocol in the Boulder software. Thanks also to Jacob Hoffman-Andrews, Samantha Frank, James Kasten, and Jason Baker for discussions and brainstorming on what this protocol should look like.
