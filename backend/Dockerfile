FROM ruby:3.4.12-slim@sha256:3e76621a6e7771cacf9fff99c0399baae41fc56fe58547bc846ff72c6a27c527 AS gems
RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
ENV GEM_HOME=/usr/local/bundle GEM_PATH=/usr/local/bundle BUNDLE_APP_CONFIG=/usr/local/bundle BUNDLE_PATH=/usr/local/bundle BUNDLE_FROZEN=true
COPY backend/Gemfile backend/Gemfile.lock ./
RUN bundle install --jobs 4 --retry 3

FROM ruby:3.4.12-slim@sha256:3e76621a6e7771cacf9fff99c0399baae41fc56fe58547bc846ff72c6a27c527 AS team
WORKDIR /app
ENV GEM_HOME=/usr/local/bundle GEM_PATH=/usr/local/bundle BUNDLE_APP_CONFIG=/usr/local/bundle BUNDLE_PATH=/usr/local/bundle BUNDLE_FROZEN=true
COPY --from=gems /usr/local/bundle/ /usr/local/bundle/
COPY backend/Gemfile backend/Gemfile.lock ./
RUN bundle check
COPY backend/app.rb backend/config.ru ./
COPY backend/config/ config/
COPY backend/lib/ lib/
COPY backend/db/migrations/ db/migrations/
COPY backend/web/ web/
EXPOSE 8080
CMD ["bundle", "exec", "puma", "-C", "config/puma.rb"]
