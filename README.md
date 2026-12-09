<a href="https://sublimesecurity.com"><img src="https://github.com/user-attachments/assets/6195a83e-0b03-4c49-ba67-cda02a1e8378" width="75px" alt="Sublime Logo" /></a>
 
Sublime Rules
==========
by Sublime Security

This repo contains open-source rules for [Sublime](https://github.com/sublime-security/sublime-platform) for detecting and preventing email attacks like BEC, malware, and credential phishing. Try out the cloud offering for free at [Sublime Cloud](https://docs.sublime.security/docs/sublime-managed) 

Examples
----------
- [Callback scams from FreshBooks](https://github.com/sublime-security/sublime-rules/blob/main/detection-rules/service_abuse_freshbooks_callback.yml)
- [Reserved domains in the Message-ID header](https://github.com/sublime-security/sublime-rules/blob/main/detection-rules/headers_reserved_domain.yml)
- [Images split into fragments to evade detection](https://github.com/sublime-security/sublime-rules/blob/main/detection-rules/evasion_fragmented_image_body_shared_cid.yml)
- [Right-to-left text obfuscation](https://github.com/sublime-security/sublime-rules/blob/main/detection-rules/html_bidi_rtl_override.yml)
- [Credential phishing with JavaScript date tricks](https://github.com/sublime-security/sublime-rules/blob/main/detection-rules/credential_theft_js_date_manipulation.yml)
- [Calendar invites with the recipient encoded in a link](https://github.com/sublime-security/sublime-rules/blob/main/detection-rules/attachment_ics_rcpt_encoded_fragment.yml)

Community Rule Feeds
----------
Browse rule feeds shared by the community under the [`sublime-rules`](https://github.com/topics/sublime-rules) topic.

Contributing
----------
This repo doesn't accept pull requests. See [CONTRIBUTING.md](CONTRIBUTING.md) to report a rule problem or build your own rule feed.

Learn more
----------
- [Blog](https://sublime.security/blog)
- [Docs](https://docs.sublimesecurity.com)
- [Message Query Language (MQL) reference](https://docs.sublimesecurity.com/docs/message-query-language)
- [Release log](https://new.sublimesecurity.com)

Follow us on [Twitter](https://twitter.com/sublime_sec) for updates on new rules and detection capabilities.
