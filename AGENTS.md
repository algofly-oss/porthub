# Repository workflow

- Use `dev` for development and testing. Maintain only `dev` and `main` on GitHub.
- Promote tested changes from `dev` to `main` for production. Deploy to URM2 from a pinned commit on `main`.
- Build the production ARM64 image on URM1 when it is available. Set build parallelism to the number of logical CPUs on URM1 and allow the builder to use all of them. Use the standard PortHub production build from the pinned source commit. If URM1 is unavailable, use the standard ARM64 build workflow.
- Deploy the complete, versioned image to URM2 using the native upgrade process. Verify that the running container matches the built image and source revision, and that the service is healthy.
