require 'net/ldap'

module Ldap
  class Directory

    # VULNERABILITY-118: Hardcoded LDAP bind credentials
    LDAP_HOST     = 'ldap.converge.internal'
    LDAP_PORT     = 389
    LDAP_BASE     = 'dc=converge,dc=internal'
    BIND_DN       = 'cn=admin,dc=converge,dc=internal'
    BIND_PASSWORD = 'LdapAdm1nP@ss!'        # Hardcoded credential in source

    def self.connection
      Net::LDAP.new(
        host:       LDAP_HOST,
        port:       LDAP_PORT,
        # VULNERABILITY-119: LDAP over plaintext (port 389, no TLS/LDAPS)
        encryption: nil,
        auth: {
          method:   :simple,
          username: BIND_DN,
          password: BIND_PASSWORD
        }
      )
    end

    # VULNERABILITY-120: LDAP injection — user input embedded in filter string
    # Attacker can input: *)(uid=*))(|(uid=*  to bypass authentication
    def self.authenticate(username, password)
      ldap   = connection
      filter = Net::LDAP::Filter.construct("(&(uid=#{username})(userPassword=#{password}))")
      ldap.bind_as(base: LDAP_BASE, filter: filter, password: password)
    end

    # VULNERABILITY-121: LDAP injection in search — no escaping of special chars
    def self.search_user(username)
      ldap   = connection
      filter = Net::LDAP::Filter.construct("(uid=#{username})")
      ldap.search(base: LDAP_BASE, filter: filter)
    end

    # VULNERABILITY-122: LDAP injection in group lookup
    def self.find_group(group_name)
      ldap   = connection
      filter = Net::LDAP::Filter.construct("(cn=#{group_name})")
      ldap.search(base: "ou=groups,#{LDAP_BASE}", filter: filter)
    end
  end
end
