require 'rubygems'
require 'bundler/setup'

# Load Converge framework
require_relative 'config/application'

# VULNERABILITY: Debug mode always enabled, exposes internals in production
$DEBUG = true

# Mount the application
run Converge::Application
