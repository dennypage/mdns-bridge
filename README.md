# mDNS Bridge (mdns-bridge)

**mdns-bridge is a daemon for forwarding mDNS data between network
interfaces. It is intended for use by firewalls to provide service
discovery across network segments, with and without filtering, for
both IPv4 and IPv6.**

---

### The Command Line

The command line usage for mdns-bridge is:

```
mdns-bridge [-h] [-f] [-s] [-w] [-c config_file] [-p pid_file]

    -h                  Display usage
    -f                  Run in the foreground           (default is to self-background)
    -s                  Log notifications via syslog    (default is stderr)
    -w                  Warn for mDNS decode errors that are silent by default
    -x                  Dump configuration and exit
    -c config_file      Configuration file to use       (default is mdns-bridge.conf)
    -p pid_file         Process ID filename             (default is no pid file)
```

##### Example:

```mdns-bridge -s -c /etc/mdns-bridge.conf -p /var/run/mdns-bridge.pid```

See the Configuration File Format section below for more information on
configuring mdns-bridge.

---

### Forwarding and Filtering

By default mDNS Bridge forwards all service information between interfaces,
however one of the biggest benefits offered by mdns-bridge is its ability to
provide filtering on the service information shared between networks.

mdns-bridge has very flexible filtering, supporting a global filter list that
applies to all interfaces, individual interface filter lists for both inbound
and outbound, all with the ability to separately control questions (queries)
and answers (resource records).

#### Labels

The filter matching in mdns-bridge is based on a subset of an mDNS name. A
filter is one or more "labels" (a DNS term) from an mDNS name. Labels are
commonly separated by a `.` in mDNS names.

##### Example mDNS names:
*  `Office-Printer._ipp._tcp.local`
*  `Office-Printer._ipps._tcp.local`
*  `Personal-Printer._ipp._tcp.local`
*  `MyAppleTV._airplay._tcp.local`
*  `mywebserver._http._tcp.local`
*  `laptop._ssh._tcp.local`

In these examples, `Office-Printer`, `_ipp`, `_ipps`, `_tcp`, `local`,
`Personal-Printer`, `MyAppleTV`, `_airplay`, `mywebserver`, `_http`,
`laptop` and `_ssh` are all labels.

In general, filtering should be applied at the service level. In the
above examples, `_ipp`, `_ipps`, `_airplay`, `_http` and `_ssh` are
labels that denote services.

### Filters

A filter consists of one or more labels. Labels in mdns-bridge are
treated as case sensitive. It is not necessary (or useful) to
include `_tcp` or `local` labels in filters as these are redundant.

##### Examples of (useful) filters based on the above DNS names:
```
    _ipp                      Select the Internet Printing Protocol (_ipp)
                              services for all hosts.
    Office-Printer            Select all services on host Office Printer.
    Office-Printer._ipp       Select all the Internet Printing Protocol on
                              host Office Printer.
    _airplay                  Select all Airplay services.
    MyAppleTV._airplay        Select the Airplay service on host MyAppleTV.
```

Note that when specifying allow filters, it is generally necessary to allow
an entire service, such as `_airplay`, rather than a hostname/service
combination such as `MyAppleTV._airplay`. Filters including hostnames are
best used ***only*** with a deny filter.


### Filter Lists

A filter list is a comma separated list of tokens consisting of filters
(names), along with an indication of how the filters are to be applied.

There are two ways of assigning a filter list.

#### Embedded control tokens
The most flexible way of assigning a filter list is with embedded tokens
indicating how the filters are to be applied. This method allows for
independent control over queries and resource records, and is the
recommended approach.

The following control tokens are available:
* `<allow>`<br>
  Names that match one of the following filters are allowed in both queries
  and resource records. Names that do not match are denied.
* `<deny>`<br>
  Names that match one of the following filters are denied in both queries
  and resource records. Names that do not match are allowed.
* `<q-allow>`<br>
  Names that match one of the following filters are allowed in queries.
  Names that do not match are denied.
* `<q-deny>`<br>
  Names that match one of the following filters are denied in queries.
  Names that do not match are allowed.
* `<r-allow>`<br>
  Names that match one of the following filters are allowed in resource
  records. Names that do not match are denied.
* `<r-deny>`<br>
  Names that match one of the following filters are denied in resource
  records. Names that do not match are allowed.

##### Notes:
* If a control token is followed by an empty list empty (no names provided),
  then the control applies to all names.
* The default is to allow all queries and resource records.

##### Example filter list assignments using control tokens:
```
    # Allow specific filters for both query and resource records.
    inbound-filters = <allow>, _ipp, _ipps, _airplay
    # Deny specific filters for both query and resource records.
    inbound-filters = <deny>, _http, _ssh
    # Specify independent filters for query and resource records.
    inbound-filters = <q-deny>, _http, _ssh, <r-allow>, _ipp, _ipps, _airplay
    # Allow everything.
    inbound-filters = <allow>
    # Deny everything.
    inbound-filters = <deny>
    # Deny all queries, but allow all resource records (good for untrusted networks).
    inbound-filters = <q-deny>, <r-allow>
```

#### Property name control
The other way of assigning a filter list is by using properties indicating
what how the filters are to be applied. This method only allows specifying
lists that apply to both query and resource records, and is maintained for
backward compatibility.

There is a special filter called the "all" filter, which consists of a
single element "`<all>`", and is equivalent to an empty list.<br>
Use of the "`<all>`" filter is unnecessary, and is also maintained for
backward compatibility.

##### Example filter list assignments using property name control:
```
    # Allow specific filters for both query and resource records.
    allow-inbound-filters = _ipp, _ipps, _airplay
    # Deny specific filters for both query and resource records.
    deny-inbound-filters = _http, _ssh, mywebserver._http
    # Deny everything.
    deny-inbound-filters = <all>
```

---

# Configuration File Format

The configuration file for mdns-bridge is an ini styled file, containing a
global configuration section, and optionally an interface section for each
configured interface.

## The Global Section

The global section is required, and must be the first section in the
configuration file.

#### Example global section:

```
[global]
  # The list of interfaces (mandatory).
  interfaces = ix0, igc0, igc1

  # Optionally Disable ipv4.
  disable-ipv4 = no

  # Optionally Disable ipv6.
  disable-ipv6 = no

  # An optional list of filters to globally allow.
  inbound-filters = <allow>, _ipp, _ipps, _airplay
```

#### The following properties may be defined in the global section:

* `interfaces`:<br>
    The list of interfaces that mdns-bridge will operate on. All interfaces
    listed must be present in the system. This property is required.
* `disable-ipv4`:<br>
    This allows IPv4 to be disabled globally. Valid values are `yes` or `no`.
    The default is `no`.
* `disable-ipv6`:<br>
    This allows IPv6 to be disabled globally. Valid values are `yes` or `no`.
    The default is `no`.
* `inbound-filters`:<br>
    If defined, this filter list will be applied to incoming packets on all
    interfaces. The default is to allow all names.
* `allow-inbound-filters`:<br>
    This is the same as `inbound-filters` with an `<allow>` control token.
    Maintained for backward compatibility.
* `deny-inbound-filters`:<br>
    This is the same as `inbound-filters` with a `<deny>` control token.
    Maintained for backward compatibility.

##### Notes:
* Only one global filter list may be provided.
* The global filter is applied immediately upon receipt of packets from
    any interface, prior to processing any interface specific filters.
    Interface specific filters do not override the global filter.
* The default behavior is to allow all names.

---

## Interface Sections

Interface sections are optional and may be in any order. All properties in
an interface section are optional.

#### Example interface section:

```
[ix0]
  # Optionally Disable ipv4.
  disable-ipv4 = no

  # Optionally Disable ipv6.
  disable-ipv6 = no

  # An optional inbound filter
  inbound-filters = <allow>, _ipp, _ipps, _airplay

  # An optional outbound filter
  outbound-filters = <deny>, _ssh

  # Optional filters to use for packets from specific peers
  peer-outbound-filters = igc0, <allow>, _ipp, _ipps
  peer-outbound-filters = igc1, <deny>, _airplay
```

#### The following properties may be defined in interface sections:

* `disable-ipv4`:<br>
    This allows IPv4 to be disabled for this interface.
    Valid values are `yes` or `no`. The default is `no`.
* `disable-ipv6`:<br>
    This allows IPv6 to be disabled for this interface.
    Valid values are `yes` or `no`. The default is `no`.
* `inbound-filters`:<br>
    If defined, the filter list list will be applied to incoming packets
    on the interface. The default is to allow all names.
* `outbound-filters`:<br>
    If defined, the filter list list will be applied to outgoing packets
    on the interface. The default is to allow all names.
* `peer-outbound-filters`:<br>
    If defined, the filter list will be applied to packets that originate
    from a specific peer interface. The value of this property is the peer
    interface name followed by a filter list.
* `allow-inbound-filters`:<br>
    This is the same as `inbound-filters` with an `<allow>` control token.
    Maintained for backward compatibility.
* `deny-inbound-filters`:<br>
    This is the same as `inbound-filters` with a `<deny>` control token.
    Maintained for backward compatibility.
* `allow-outbound-filters`:<br>
    This is the same as `outbound-filters` with an `<allow>` control token.
    Maintained for backward compatibility.
* `deny-outbound-filters`:<br>
    This is the same as `outbound-filters` with a `<deny>` control token.
    Maintained for backward compatibility.
* `peer-allow-outbound-filters`:<br>
    This is the same as `peer-outbound-filters` with an `<allow>` control
    token. Maintained for backward compatibility.
* `peer-deny-outbound-filters`:<br>
    This is the same as `peer-outbound-filters` with an `<deny>` control
    token. Maintained for backward compatibility.

##### Notes:
* The property to enable or disable IPv4/IPv6 cannot override the global
    setting. I.E. if the global setting is `disable-ipv6 = yes`, an
    interface may not specify `disable-ipv6 = no`.
* Only one inbound filter list may be provided.
* Inbound interface filters are applied following the global filters.
    An inbound interface filter does not override the global filter list.
* Only one interface wide outbound filter list may be provided.
* Only one peer specific outbound filter list may be provided per peer
    interface.
* A peer specific outbound filter list overrides (replaces) an interface
    wide outbound filter list for packets that originate from the peer
    interface.
* Outbound interface filters are applied prior to sending packets to
    the interface.
* The default behavior is to allow all names inbound and outbound.

---

## Technical information

### Supported mDNS types
The following mDNS types are supported by mdns-bridge:

| Type    |  ID  | Description               | Name Filtering            |
| :------ | ---: | :------------------------ | :------------------------ |
| A       |   1  | IPv4 address              | none                      |
| CNAME   |   5  | Name alias                | Target name               |
| PTR     |  12  | Pointer to a name         | Target name               |
| HINFO   |  13  | Host information          | Owner domain name         |
| TXT     |  16  | Text records              | Owner domain name         |
| AAAA    |  28  | IPv6 address              | none                      |
| SRV     |  33  | Service location          | Owner domain name         |
| DNAME   |  39  | Domain alias              | Target name               |
| OPT     |  41  | EDNS indicator            | none                      |
| NSEC    |  47  | Nonexistence indicator    | none                      |
| SVCB    |  64  | Service binding           | Owner domain name         |
| HTTPS   |  65  | Service binding (https)   | Owner domain name         |
| ANY     | 255  | All record types request  | Owner domain name         |

##### Notes:
* Link local addresses in A and AAAA resource records are never forwarded.
* While the A, AAAA, OPT and NSEC records are not filtered by name, they
  will not be forwarded if the section they are part of (queries or
  resource records) is a deny all list.
* PTR records are filtered by name in resource records only. PTR queries
  will always be forwarded unless the query section is a deny all list.

---

### Unsupported mDNS types
The following mDNS types are not supported by mdns-bridge, and will be
dropped if found in mDNS packets:

| Type    |  ID  | Description               |
| :------ | ---: | :------------------------ |
| NS      |   2  | Name server               |
| SOA     |   6  | Zone authority            |
| MX      |  15  | Mail exchange             |
| RP      |  17  | Responsible person        |
| AFSDB   |  18  | AFS database cell         |
| RT      |  21  | No longer used            |
| PX      |  26  | No longer used            |
| KX      |  36  | Key exchange              |

The (-w) option enables a warning message whenever an unsupported type
is encountered.

**If anyone encounters a valid use case for an unsupported mDNS
type, please create an issue describing the situation.**
