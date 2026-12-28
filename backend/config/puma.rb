threads 2, 8
workers Integer(ENV.fetch('WEB_CONCURRENCY', '1'))
bind 'tcp://0.0.0.0:8080'
environment ENV.fetch('RACK_ENV', 'production')
