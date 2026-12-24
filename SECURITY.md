# Security

Please report problems privately, with GitHub's **Report a vulnerability** button in the Security tab of this repository. Don't open a public issue.

Tell us the version (`cerberus-agent version`), what you did and what happened.

These would be serious, and we want to hear about them:

- a way to change the firewall without the signature of a trusted key, or to use an order twice, late or on another server
- a way to make the agent change a rule outside its own table, or run anything but `nft`
- a way for a stranger to get through a hidden port
- a way to lose access that isn't undone after two and a half minutes
- a case where `cerberus-agent off` doesn't show every port
- anything sent that `Report` in `guard.go` doesn't list
