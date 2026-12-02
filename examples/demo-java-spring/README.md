# Night-shift worker · Java

**100% synthetic demo data.** This is not a production service. Every booking and the placeholder password in `application.yml` were written for this fixture.

Spring injects `MooringMapper` into `MooringPolicy`. MyBatis asks an in-memory H2 database how many units the night shift has reserved: 7 + 5. Capacity is 24, so the worker prints `night: 12 free` and exits. It opens no web listener.

Run [the end-to-end demo](../README.md) to change the capacity in a temporary copy. If running the original worker directly, use JDK 11 and Maven with cached dependencies; the pinned legacy framework versions are for compatibility testing, not deployment.
