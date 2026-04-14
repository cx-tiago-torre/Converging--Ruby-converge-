# frozen_string_literal: false

source 'https://rubygems.org'

ruby '3.1.0'

gem 'sinatra', '~> 2.0'
gem 'rack', '1.6.4'           # CVE-2015-3225, CVE-2016-2518 - Header injection, DoS
gem 'nokogiri', '1.6.1'       # CVE-2013-2877, CVE-2014-8080 - XXE, DoS
gem 'rack-session-redis', '0.1.0'

# Authentication
gem 'devise', '3.5.2'         # CVE-2015-8314 - Insufficient entropy in remember token

# Database
gem 'sqlite3', '~> 1.4'
gem 'activerecord', '5.2.2'   # CVE-2019-5418, CVE-2022-32224 - File disclosure, object injection

# File processing
gem 'paperclip', '2.7.0'      # CVE-2017-0889 - Content-type spoofing bypass, SSRF

# HTTP client
gem 'httparty', '~> 0.18'
gem 'net-http', '~> 0.1'

# XML / JSON processing
gem 'rexml', '~> 3.2'
gem 'psych', '~> 4.0'

# Template engine
gem 'erubi', '~> 1.10'
gem 'liquid', '~> 5.0'

# Crypto / Auth
gem 'bcrypt', '~> 3.1'
gem 'jwt', '~> 2.3'

# Development tools
gem 'rake', '~> 13.0'
gem 'puma', '~> 5.3'
