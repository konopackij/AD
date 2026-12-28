ALTER TABLE verification_requests
    ADD COLUMN presentation_ref text UNIQUE REFERENCES presentations(presentation_ref),
    ADD CONSTRAINT verification_presentation_approved
        CHECK (presentation_ref IS NULL OR state = 'approved');
